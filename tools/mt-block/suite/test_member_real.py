# Round 464 (tests owed T133's "with a real member" and "with a model head"; docs\block-layer-spec.md 8j's state lines, EVM-I1 to EVM-I5,
# and 7z's open with `tail`, HS-I17): a real member of the mini 35B on the CPU (CUDA_VISIBLE_DEVICES=-1, MT_BLOCK_NGL 0, the file shared:
# MT_BLOCK_SHARE_WEIGHTS=1) with MT_BLOCK_EVENTS=1 and an offer file, its watches driven as the engine and the system would drive them;
# every model process under memguard's guard. A fake member runs none of the places, paging, give-way and stop-now watches (8j's failure
# table), so round 383's EV cases could not show them.
#   MR1  start first with the binary's version; ready with its block, places 2, public true, keep_warm "off" and keep_warm_why "cpu"
#        (round 692: under --card, keep_warm "on" and no keep_warm_why, a card member's)
#   MR2  the offer's places 2 -> 1 -> 2: a places line offered 1 within 3 s; the raise within 10 min of it refused and said, no places
#        line offered 2 (member-offer-spec 14: 10 min between raises; run 1's mend; its raise after 10 min not waited for)
#   (the order: MR1, MR2, MR5, MR6, then MR3 and MR4, whose withdrawn places and goodbye would refuse MR6's head)
#   MR3  the paging test file (MT_BLOCK_TEST_PAGING) made: a paging line "paging" with its cap within 20 s (its way back, after 10 min of
#        calm, not waited for: named)
#   MR4  the squeeze test file (MT_BLOCK_TEST_SQUEEZE) made: give_way "card" within 12 s, then bye true within 40 s; removed: "off" within 75 s (back
#        after 60 s whole: round 284; run 1's mend)
#   MR5  the offer's stop_now true, then false: stop_now on true, then on false, each within 1.5 s
#   MR6  a plain head's 8 words on it: a session line joined (sessions 1, used 1), then left (sessions 0, used 0)
#   MR7  head-serve on a real member of 25-38 (its end 39): the open's tail 39, and no tail in the open with MT_BLOCK_TAIL 39: the two
#        answers byte for byte (HS-I17)
#   MF1  (round 466; only with --only MF1) MT_BLOCK_MEM_CHECK=0 with MT_BLOCK_TEST_FREE_MB=500: the member refused at its start, exit 3
#   python tools\mt-block\suite\test_member_real.py [--exe ...\mt-block-r463.exe] [--only MR1,MR7] [--out DIR]
import argparse, json, os, re, socket, subprocess, sys, threading, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=os.path.join(TREE, r'llama.cpp-mt-r278b\mt-block-r463.exe'))
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--only', default='')
ap.add_argument('--out', default=os.path.join(os.path.join(TREE, r'results\r460-r479\r464'), 'mr-' + time.strftime('%H%M%S')))
ap.add_argument('--card', action='store_true', help='round 679 (G.42 (f)): the card visible, members at --ngl, heads at --head-ngl; memguard\'s card mode')
ap.add_argument('--ngl', type=int, default=99); ap.add_argument('--head-ngl', type=int, default=0)
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out); os.makedirs(ARGS.out, exist_ok=True)
if ARGS.card: os.environ['LAB_MEM_CARD'] = '1'; os.environ.pop('CUDA_VISIBLE_DEVICES', None)   # round 679: memguard's card mode (round 677) before its import
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memguard import guard, avail_gb
ONLY = set(x for x in ARGS.only.split(',') if x)
RESULTS = []; PROCS = []
import atexit
def _kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(_kill_all)
def log(*x):
    line = ' '.join(str(v) for v in x); print(line, flush=True)
    with open(os.path.join(ARGS.out, 'mr.log'), 'a', encoding='utf-8') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(name): return os.path.join(ARGS.out, name)
def rd(p):
    try: return open(p, encoding='utf-8', errors='replace').read()
    except OSError: return ''
BASE_ENV = {'CUDA_VISIBLE_DEVICES': '-1', 'MT_BLOCK_HEAD_NGL': '0', 'MT_BLOCK_FLUSH': '1', 'MT_BLOCK_PAUSE_MAX_S': '10'}
if ARGS.card: BASE_ENV.pop('CUDA_VISIBLE_DEVICES'); BASE_ENV['MT_BLOCK_HEAD_NGL'] = str(ARGS.head_ngl)   # round 679 (G.42 (f)): the card visible
NGL_M = str(ARGS.ngl) if ARGS.card else '0'   # round 679: a member's NGL (0 on the CPU, as before)
P = [45900 + (os.getpid() % 100) * 10]
def port():
    while True:
        P[0] += 1
        if P[0] > 48999: P[0] = 45900
        s = socket.socket()
        try: s.bind(('127.0.0.1', P[0])); s.close(); return P[0]
        except OSError: s.close()
SEQ = [10]
def write_offer(path, **kw):   # a temporary file and a rename, seq raised (as the engine writes it)
    SEQ[0] += 1; o = {'v': 1, 'seq': SEQ[0], 'stop_now': False, 'places': 2}; o.update(kw)
    open(path + '.tmp', 'w', newline='\n').write(json.dumps(o)); os.replace(path + '.tmp', path)
class Member:   # a real member of the mini's layers 25.. (end: its block's end layer, exclusive)
    def __init__(self, tag, env=None, end=None):
        self.port = port(); self.tag = tag; e = dict(os.environ); e.update(BASE_ENV)
        e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_VERBOSE': '1', 'MT_BLOCK_NGL': NGL_M}); e.update(env or {})
        guard(2.5, 'member ' + tag); self.out = F(tag + '.txt')
        self.p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(self.port)] + ([str(end)] if end else []), stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e)
        PROCS.append(self.p); t0 = time.time()
        while time.time() - t0 < 300 and 'MEMBER ready' not in rd(self.out) and self.p.poll() is None: time.sleep(0.2)
        self.ready = 'MEMBER ready' in rd(self.out)
    def text(self): return rd(self.out)
    def evs(self, **kw):
        r = []
        for l in self.text().splitlines():
            if l.startswith('EV1 '):
                try: j = json.loads(l[4:])
                except Exception: continue
                if all(j.get(k) == v for k, v in kw.items()): r.append(j)
        return r
    def wait_ev(self, limit, n0=0, **kw):   # seconds until a line of these fields beyond the first n0 of them, or None
        t0 = time.time()
        while time.time() - t0 < limit:
            if len(self.evs(**kw)) > n0: return time.time() - t0
            time.sleep(0.1)
        return None
    def kill(self):
        try: self.p.kill()
        except Exception: pass

T1 = 'Explain in plain English how a home router decides which incoming packets to let in. zq-marker-464'
def serve(tag, members, env, **openkw):   # head-serve: open, one turn of 40 words; its answer's text
    e = dict(os.environ); e.update(BASE_ENV); e.update(env); guard(5.0, 'head ' + tag)
    p = subprocess.Popen([ARGS.exe, 'head-serve', F(tag + '.head.txt')], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(F(tag + '.head.err'), 'wb'), env=e, bufsize=0); PROCS.append(p)
    ev = []
    def rdr():
        for l in iter(p.stdout.readline, b''):
            try: ev.append(json.loads(l.decode('utf-8')))
            except Exception: ev.append({'ev': '?bad line?'})
    th = threading.Thread(target=rdr, daemon=True); th.start()
    def send(x):
        try: p.stdin.write((json.dumps(x) + '\n').encode('utf-8')); p.stdin.flush()
        except OSError: pass
    o = {'op': 'open', 'model': ARGS.model, 'split': 25, 'layout': None, 'cuts': None, 'reach': 'mine', 'tier': None, 'members': ['127.0.0.1:%d' % m.port for m in members], 'choose': False}; o.update(openkw)
    send(o); t0 = time.time()
    while time.time() - t0 < 300 and not any(x.get('ev') == 'ready' for x in ev) and p.poll() is None: time.sleep(0.1)
    send({'op': 'turn', 'text': T1, 'max_words': 40}); t0 = time.time()
    while time.time() - t0 < 400 and not any(x.get('ev') == 'end' for x in ev) and p.poll() is None: time.sleep(0.2)
    try: p.stdin.close()
    except OSError: pass
    try: rc = p.wait(30)
    except subprocess.TimeoutExpired: p.kill(); rc = None
    th.join(5)
    end = next((x for x in ev if x.get('ev') == 'end'), None)
    return ''.join(x.get('text', '') for x in ev if x.get('ev') == 'words' and x.get('turn') == 1), end, rc, rd(F(tag + '.head.err'))

def cases():
    need = [n for n in ('MR1', 'MR2', 'MR3', 'MR4', 'MR5', 'MR6') if want(n)]
    if need:
        off = F('MR.offer'); pgf = F('MR.paging'); sqf = F('MR.squeeze'); write_offer(off)
        m = Member('MR-m', {'MT_BLOCK_EVENTS': '1', 'MT_BLOCK_OFFER': off, 'MT_BLOCK_TEST_PAGING': pgf, 'MT_BLOCK_TEST_SQUEEZE': sqf})
        time.sleep(1.5)
        if want('MR1'):
            ls = [l for l in m.text().splitlines() if l.startswith('EV1 ')]; first = json.loads(ls[0][4:]) if ls else {}; r = m.evs(ev='ready')
            ver = re.search(rb'mt-block v[0-9]+\.[0-9]+ \([^\x00]*?\)(?=\x00)', open(ARGS.exe, 'rb').read()); ver = ver.group(0).decode() if ver else '?'
            ok = m.ready and first.get('ev') == 'start' and first.get('version') == ver and first.get('role') == 'member' and r and r[0].get('places') == 2 and r[0].get('public') is True \
                 and (r[0].get('keep_warm') == 'off' and r[0].get('keep_warm_why') == 'cpu' if not ARGS.card else r[0].get('keep_warm') == 'on' and 'keep_warm_why' not in r[0]) \
                 and r[0].get('first') == 25 and r[0].get('last') == 39   # round 692: under --card a card member's ready (keep_warm "on", no why)
            result('MR1', ok, 'the first line %s; ready %s' % ({k: first.get(k) for k in ('ev', 'role', 'version')}, r and r[0]))
        if want('MR2'):
            n1 = len(m.evs(ev='places', offered=1)); write_offer(off, places=1); t1 = m.wait_ev(3, n1, ev='places', offered=1)
            n2 = len(m.evs(ev='places', offered=2)); time.sleep(0.6); write_offer(off, places=2); t2 = m.wait_ev(3, n2, ev='places', offered=2)
            refused = 'OFFER: raise to 2 places refused: the commitment changed' in m.text() and '(10 min between raises)' in m.text()
            ok = t1 is not None and t2 is None and refused   # run 1's mend: a raise within 10 min of a commitment change is refused, said (member-offer-spec 14); its raise after 10 min not waited for
            result('MR2', ok, 'places lines %s; offered 1 after %s s; the raise within 10 min refused and said %s, no places line offered 2 %s' % ([(j['offered'], j['state']) for j in m.evs(ev='places')], t1 and '%.2f' % t1, refused, t2 is None))
        if want('MR5'):
            time.sleep(1.0); write_offer(off, stop_now=True); t1 = m.wait_ev(1.5, ev='stop_now', on=True)
            time.sleep(0.6); write_offer(off, stop_now=False); t2 = m.wait_ev(1.5, ev='stop_now', on=False)
            ok = t1 is not None and t2 is not None
            result('MR5', ok, 'stop_now on true after %s s, on false after %s s; its lines %s' % (t1 and '%.2f' % t1, t2 and '%.2f' % t2, [j['on'] for j in m.evs(ev='stop_now')]))
        if want('MR6'):
            time.sleep(2.0); pf = F('MR6-prompt.txt'); open(pf, 'w', encoding='utf-8', newline='\n').write(T1)
            e = dict(os.environ); e.update(BASE_ENV); e.update({'MT_BLOCK_PROMPT_FILE': pf, 'MT_BLOCK_TAIL': 'none'}); guard(5.0, 'head MR6')
            r = subprocess.run([ARGS.exe, 'head', ARGS.model, '25', '7', F('MR6.txt'), str(m.port)], stdout=open(F('MR6.txt.stdout'), 'w'), stderr=open(F('MR6.txt.err'), 'w'), env=e, timeout=600)
            time.sleep(1.5); ss = m.evs(ev='session')
            j = next((x for x in ss if x['state'] == 'joined'), None); lf = next((x for x in ss if x['state'] == 'left'), None)
            ok = r.returncode == 0 and j is not None and j['sessions'] == 1 and j['used'] == 1 and lf is not None and lf['sessions'] == 0 and lf['used'] == 0
            result('MR6', ok, 'the head\'s exit %s; session lines %s' % (r.returncode, [(x['state'], x['sessions'], x['used']) for x in ss]))
        if want('MR3'):
            open(pgf, 'w').write('1'); t = m.wait_ev(20, ev='paging', state='paging'); pg = m.evs(ev='paging', state='paging')
            os.remove(pgf)
            ok = t is not None and pg and isinstance(pg[0].get('cap'), int)
            result('MR3', ok, 'paging "paging" after %s s, its line %s (its way back after 10 min of calm not waited for)' % (t and '%.1f' % t, pg and pg[0]))
        if want('MR4'):
            open(sqf, 'w').write('1'); t1 = m.wait_ev(12, ev='give_way', state='card'); t2 = m.wait_ev(40, ev='give_way', bye=True)
            os.remove(sqf); t3 = m.wait_ev(75, ev='give_way', state='off')   # run 1's mend: back after 60 s whole of good readings (round 284's rule)
            ok = t1 is not None and t2 is not None and t3 is not None
            result('MR4', ok, 'give_way "card" after %s s, bye true after %s s, "off" after %s s; its lines %s' % (t1 and '%.1f' % t1, t2 and '%.1f' % t2, t3 and '%.1f' % t3, [(j['state'], j['bye']) for j in m.evs(ev='give_way')]))
        m.kill()
    if 'MF1' in ONLY:   # round 466's case: only when named (round 464's run is MR1-MR7)
        rc, refused, ready = mf1()
        result('MF1', rc == 3 and refused and not ready, 'MT_BLOCK_MEM_CHECK=0 with MT_BLOCK_TEST_FREE_MB=500: exit %s, refused %s, ready %s' % (rc, refused, ready))
    if want('MR7'):
        m = Member('MR7-m', end=39)
        t_open, e1, rc1, err1 = serve('MR7-open', [m], {}, tail=39)
        t_env, e2, rc2, err2 = serve('MR7-env', [m], {'MT_BLOCK_TAIL': '39'})
        said = 'the open\'s tail: 39' in err1
        ok = m.ready and e1 is not None and e1.get('reason') == 'done' and e2 is not None and e2.get('reason') == 'done' and t_open != '' and t_open == t_env and said and rc1 == 0 and rc2 == 0
        result('MR7', ok, 'the open\'s tail said %s; ends %s, %s; the two answers %s (%d and %d characters); exits %s, %s' % (said, e1 and e1.get('reason'), e2 and e2.get('reason'), 'the same' if t_open == t_env else 'DIFFER', len(t_open), len(t_env), rc1, rc2))
        m.kill()
def mf1():   # round 466 (block-layer-spec 8c, the child contract's N6): MT_BLOCK_MEM_CHECK=0 no longer turns the fit checks off
    port_ = port(); e = dict(os.environ); e.update(BASE_ENV)
    e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': '1', 'MT_BLOCK_TEST_NOWIPE_OK': '1', 'MT_BLOCK_NGL': NGL_M, 'MT_BLOCK_MEM_CHECK': '0', 'MT_BLOCK_TEST_FREE_MB': '500'})
    out = F('MF1.txt'); guard(2.5, 'member MF1')
    p = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(port_)], stdout=open(out, 'w'), stderr=open(out + '.err', 'w'), env=e); PROCS.append(p)
    try: rc = p.wait(120)
    except subprocess.TimeoutExpired: rc = None; p.kill()
    t = rd(out); return rc, 'MEMBER refused: its share does not fit' in t, 'MEMBER ready' in t
if __name__ == '__main__':
    log('round 464 test_member_real on %s (the model %s), free RAM %.1f GB, out results\\%s, %s' % (os.path.basename(ARGS.exe), os.path.basename(ARGS.model), avail_gb(), os.path.relpath(ARGS.out, os.path.join(TREE, r'results')), time.strftime('%H:%M:%S')))
    t0 = time.time()
    try: cases()
    finally: _kill_all()
    n_ok = sum(1 for _, ok in RESULTS if ok)
    log('SUMMARY: %d of %d passed in %.0f s' % (n_ok, len(RESULTS), time.time() - t0))
    sys.exit(0 if n_ok == len(RESULTS) else 1)
