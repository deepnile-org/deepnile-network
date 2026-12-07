# Round 846 (3 Dec 2026; the mt-block lane's helper, rounds 846-849 and 880-889; tests owed 314, decision 268): the own run's experts on
# the card for the device's own user, block-layer-spec 8r "The experts on the card for the device's own user" (11) (mt-block v2.214).
# The mini (its 40 layers' 120 expert tensors) on this PC's card: LAB_MEM_CARD=1 (memguard's card mode) and its guard before every model
# process, the card listing no other model process before each case; 16 words; one pass each. The whole file runs inside one hold of
# the lab's CPU lock taken by its caller.
#   EC1 nothing set (it fits): the "every tensor on the card" line once; no expert tensor's "buffer type overridden" line; the load's
#       CUDA0 model buffer above 3,000 MiB; the end line with X at most the figure D + M (EXC-I4); exit 0; a text
#   EC2 MT_BLOCK_CARD_RESERVE_MB = the card's total - 320 - 4,000 (the free figure lowered: a room of about 4,000 MB): the "experts on
#       the CPU" line naming D, M and a room of 3,900-4,100 MB with D + M above it; every expert tensor overridden to the CPU (120); the
#       CUDA0 model buffer below 3,000 MiB and above 1,000 (the layers still on the card); 8c's CARD line "takes about"; exit 0
#   EC3 a `card-hold 2 <MB>` entry (the card shared with a member of this device) sized for a room of about 4,000 MB: as EC2
#   EC4 MT_BLOCK_EXPERTS_CPU=1 given: the "given ... on the CPU" line once, no dry run's figure, 120 expert tensors overridden, no end
#       line, exit 0
#   EC5 MT_BLOCK_EXPERTS_CPU=0 given: the "given ... with the rest" line once, no expert tensor overridden, exit 0
#   EC6 the network's paths: (a) a real member of layers 25 on, on the card (MT_BLOCK_NGL=99), nothing set: no OWN card line, its
#       experts overridden to the CPU (at least its 15 layers' 45); (b) a head of layers 0-24 given a member's address nobody listens at
#       (its load read, then stopped by the case): no OWN card line, at least 75 expert tensors overridden
#   Round 915 (block-layer-spec 7 (b), round 915's (40)): the room 4,900 MB by default (--room; round 846's 4,000 is under 8c's new need with
#       the experts on the CPU, about 4,276 by llama.cpp's dry run; D + M is 5,448), so EC2's and EC3's rooms are about 4,900 MB; EC2 and EC3
#       also 8c's figure ("takes about N MB") at least the process's card bytes at its end (the EXC-I4 line's); EC4 and EC5 read the absence
#       of 8r's figure by its own words (NEED), since round 911's HEAD room line and round 915's CARD line name the head's dry run
#   python tools\mt-block\suite\test_own_card.py --exe llama.cpp-mt-r278b\mt-block-r846.exe --out <folder> [--only EC1,EC4]
import argparse, os, re, socket, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser()
ap.add_argument('--exe', required=True)
ap.add_argument('--model', default=os.path.join(TREE, r'models\r260-35b-mini-k16-mtp.gguf'))
ap.add_argument('--n', type=int, default=16)
ap.add_argument('--prompt', default='Explain in plain English how a home router decides which incoming packets to let in.')
ap.add_argument('--room', type=float, default=4900.0)   # round 915: between 8c's need with the experts on the CPU (about 4,276) and D + M (5,448)
ap.add_argument('--only', default='')
ap.add_argument('--out', required=True)
ARGS = ap.parse_args()
try: sys.stdout.reconfigure(errors='replace')
except Exception: pass
ARGS.exe, ARGS.out = os.path.abspath(ARGS.exe), os.path.abspath(ARGS.out)
os.makedirs(ARGS.out, exist_ok=True)
os.environ['LAB_MEM_CARD'] = '1'; os.environ.pop('CUDA_VISIBLE_DEVICES', None)   # memguard's card mode before its import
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
    with open(os.path.join(ARGS.out, 'own-card.log'), 'a', encoding='utf-8', newline='\n') as f: f.write(line + '\n')
def result(name, ok, what): RESULTS.append((name, ok)); log('%-5s %s  %s' % (name, 'PASS' if ok else 'FAIL', what))
def want(name): return not ONLY or name in ONLY
def F(n): return os.path.join(ARGS.out, n)
def rd(p):
    try: return open(p, 'rb').read().replace(b'\r\n', b'\n').decode('utf-8', 'replace')
    except OSError: return ''
BASE_ENV = {'MT_BLOCK_HEAD_NGL': '99', 'MT_BLOCK_TAIL': 'none', 'MT_BLOCK_TOKENS': '1', 'MT_BLOCK_FLUSH': '1'}
PF = F('prompt.txt'); open(PF, 'w', encoding='utf-8', newline='\n').write(ARGS.prompt)
def clean_env(extra=None):
    e = dict(os.environ)
    for k in list(e):
        if k.startswith('MT_BLOCK_') or k.startswith('MTL_') or k.startswith('LLAMA_MT_'): e.pop(k)
    e.update(BASE_ENV); e['MT_BLOCK_PROMPT_FILE'] = PF; e.update(extra or {}); return e
def free_port():
    s = socket.socket(); s.bind(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); return p
def smi_others():
    try: q = subprocess.run(['nvidia-smi', '--query-compute-apps=pid,process_name', '--format=csv,noheader'], capture_output=True, text=True, timeout=30).stdout
    except Exception: return ['nvidia-smi unreadable']
    return [l.strip() for l in q.splitlines() if l.strip() and re.search(r'(python|mt-block|llama)', l, re.I)]
def card_free(tag):
    oth = smi_others()
    if oth: log('%s: a model process on the card already: %s: not run' % (tag, oth)); return False
    return True
GB = os.path.getsize(ARGS.model) / 2 ** 30
def own(tag, extra, timeout=900):
    out = F(tag + '.txt'); guard(GB + 1.0, 'the own run ' + tag); t0 = time.time()
    p = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', str(ARGS.n - 1), out, '-'], stdout=open(out + '.stdout', 'w'), stderr=open(out + '.err', 'w'), env=clean_env(extra))
    PROCS.append(p)
    try: p.wait(timeout)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
    return p.returncode, rd(out), rd(out + '.err'), time.time() - t0
def text_of(s):
    i = s.find('\nTEXT '); return s[i + 6:].rstrip('\n') if i >= 0 else ''
def exps_over(er): return len(re.findall(r'^tensor blk\.\d+\.ffn_(?:up|down|gate)_exps\.weight \(.*\) buffer type overridden to ', er, re.M))
def cuda0_model(er):
    xs = re.findall(r'CUDA0 model buffer size =\s*([0-9.]+) MiB', er); return float(xs[-1]) if xs else -1.0
def card_list():
    r = subprocess.run([ARGS.exe, 'card-list'], capture_output=True, text=True, timeout=60, env=clean_env({'CUDA_VISIBLE_DEVICES': '-1'}))
    m = re.search(r'^CARD \S+ total ([0-9.]+) MB used ([-0-9.]+) MB reserve ([0-9.]+) MB margin ([0-9.]+) MB room ([-0-9.]+) MB', r.stdout, re.M)
    return dict(total=float(m.group(1)), used=float(m.group(2)), reserve=float(m.group(3)), margin=float(m.group(4)), room=float(m.group(5))) if m else None
FITS = 'OWN card: every tensor on the card (decision 268): the whole model and its '
CPUL = 'OWN card: the experts on the CPU (decision 268): '
NEED = re.compile(r'the whole model and its (\d+) contexts need ([0-9]+) MB by llama\.cpp\'s dry run \(([0-9]+) MB pinned in RAM beside it; ([0-9.]+) s\), \+ ([0-9]+) MB for the process\'s own runtime, (-?[0-9]+) MB is room')
END = re.compile(r'^OWN card at the end: this process holds ([0-9]+) MB of the card and ([0-9]+) MB of card memory in the system\'s; the experts (on the card|on the CPU), the figure ([0-9]+ MB|not read) \(block-layer-spec 8r, EXC-I4\)$', re.M)
def n8c(er):   # round 915: 8c's figure in its "takes about" line
    m = re.search(r'CARD: the head takes about (\d+) MB', er); return int(m.group(1)) if m else None
def need_of(er):
    m = NEED.search(er); return dict(n=int(m.group(1)), D=int(m.group(2)), H=int(m.group(3)), s=float(m.group(4)), M=int(m.group(5)), room=int(m.group(6))) if m else None
texts = {}
if want('EC1') and card_free('EC1'):
    rc, s, er, dt = own('EC1', {}); nd = need_of(er); en = END.search(s); texts['EC1'] = text_of(s)
    x_ok = en is not None and en.group(3) == 'on the card' and en.group(4) != 'not read' and int(en.group(1)) <= int(en.group(4).split()[0])
    ok = rc == 0 and er.count(FITS) == 1 and nd is not None and nd['n'] == 3 and nd['M'] == 512 and nd['D'] + nd['M'] <= nd['room'] and exps_over(er) == 0 and cuda0_model(er) > 3000 and x_ok and len(texts['EC1']) > 0
    result('EC1', ok, 'exit %s in %.1f s; the fits line %d; %s; expert tensors overridden %d; CUDA0 model buffer %.2f MiB; end %s; text %d chars' % (rc, dt, er.count(FITS), nd, exps_over(er), cuda0_model(er), en.group(0) if en else None, len(texts['EC1'])))
if want('EC2') and card_free('EC2'):
    cl = card_list(); res = cl['total'] - cl['margin'] - ARGS.room if cl else 0
    log('EC2: card-list %s: MT_BLOCK_CARD_RESERVE_MB %.0f' % (cl, res))
    rc, s, er, dt = own('EC2', {'MT_BLOCK_CARD_RESERVE_MB': '%.0f' % res}); nd = need_of(er); en = END.search(s)
    ok = rc == 0 and er.count(CPUL) == 1 and er.count(FITS) == 0 and nd is not None and ARGS.room - 100 <= nd['room'] <= ARGS.room + 100 and nd['D'] + nd['M'] > nd['room'] and exps_over(er) == 120 \
         and 1000 < cuda0_model(er) < 3000 and 'CARD: the head takes about ' in er and en is not None and en.group(3) == 'on the CPU' and n8c(er) is not None and n8c(er) >= int(en.group(1))
    result('EC2', ok, 'exit %s in %.1f s; the CPU line %d; %s; expert tensors overridden %d; CUDA0 model buffer %.2f MiB; 8c "takes about" %s (%s MB, at least the end\'s %s MB: round 915); end %s' % (rc, dt, er.count(CPUL), nd, exps_over(er), cuda0_model(er), 'CARD: the head takes about ' in er, n8c(er), en.group(1) if en else None, en.group(0) if en else None))
if want('EC3') and card_free('EC3'):
    cl = card_list(); hold = cl['total'] - cl['margin'] - cl['reserve'] - ARGS.room if cl else 0
    hf = F('EC3.hold.txt'); hp = subprocess.Popen([ARGS.exe, 'card-hold', '2', '%.0f' % hold], stdout=open(hf, 'w'), stderr=subprocess.STDOUT, env=clean_env({'CUDA_VISIBLE_DEVICES': '-1'})); PROCS.append(hp)
    t0 = time.time()
    while time.time() - t0 < 30 and 'CARD HOLD slot' not in rd(hf) and hp.poll() is None: time.sleep(0.2)
    cl2 = card_list(); log('EC3: card-list %s: a hold of %.0f MB (role 2): %s; card-list with it %s' % (cl, hold, rd(hf).strip(), cl2))
    rc, s, er, dt = own('EC3', {}); nd = need_of(er); en = END.search(s)
    hp.kill(); hp.wait()
    ok = 'CARD HOLD slot' in rd(hf) and rc == 0 and er.count(CPUL) == 1 and er.count(FITS) == 0 and nd is not None and ARGS.room - 150 <= nd['room'] <= ARGS.room + 150 and nd['D'] + nd['M'] > nd['room'] \
         and exps_over(er) == 120 and 1000 < cuda0_model(er) < 3000 and 'CARD: the head takes about ' in er and en is not None and en.group(3) == 'on the CPU' and n8c(er) is not None and n8c(er) >= int(en.group(1))
    result('EC3', ok, 'the hold %s; exit %s in %.1f s; the CPU line %d; %s; expert tensors overridden %d; CUDA0 model buffer %.2f MiB; 8c "takes about" %s (%s MB, at least the end\'s %s MB: round 915); end %s' % ('CARD HOLD slot' in rd(hf), rc, dt, er.count(CPUL), nd, exps_over(er), cuda0_model(er), 'CARD: the head takes about ' in er, n8c(er), en.group(1) if en else None, en.group(0) if en else None))
if want('EC4') and card_free('EC4'):
    rc, s, er, dt = own('EC4', {'MT_BLOCK_EXPERTS_CPU': '1'}); GL = 'OWN card: MT_BLOCK_EXPERTS_CPU=1 given: the experts on the CPU as it says; decision 268\'s rule not read (block-layer-spec 8r)'
    ok = rc == 0 and er.count(GL) == 1 and need_of(er) is None and exps_over(er) == 120 and 'OWN card at the end' not in s
    result('EC4', ok, 'exit %s in %.1f s; the given line %d; 8r\'s figure %s; expert tensors overridden %d; CUDA0 model buffer %.2f MiB; end lines %d' % (rc, dt, er.count(GL), need_of(er), exps_over(er), cuda0_model(er), s.count('OWN card at the end')))
if want('EC5') and card_free('EC5'):
    rc, s, er, dt = own('EC5', {'MT_BLOCK_EXPERTS_CPU': '0'}); GL = 'OWN card: MT_BLOCK_EXPERTS_CPU=0 given: the experts with the rest as it says; decision 268\'s rule not read (block-layer-spec 8r)'
    ok = rc == 0 and er.count(GL) == 1 and need_of(er) is None and exps_over(er) == 0 and cuda0_model(er) > 3000
    result('EC5', ok, 'exit %s in %.1f s; the given line %d; 8r\'s figure %s; expert tensors overridden %d; CUDA0 model buffer %.2f MiB' % (rc, dt, er.count(GL), need_of(er), exps_over(er), cuda0_model(er)))
if want('EC6') and card_free('EC6'):
    pt = free_port(); mo = F('EC6a.txt'); guard(GB + 1.0, 'the member EC6a')
    me = clean_env({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_NGL': '99', 'MT_BLOCK_TEST_NOWIPE_OK': '1'}); me.pop('MT_BLOCK_HEAD_NGL', None)
    mp = subprocess.Popen([ARGS.exe, 'member', ARGS.model, '25', str(pt)], stdout=open(mo, 'w'), stderr=open(mo + '.err', 'w'), env=me); PROCS.append(mp)
    t0 = time.time()
    while time.time() - t0 < 300 and 'MEMBER ready' not in rd(mo) and mp.poll() is None: time.sleep(0.3)
    ready = 'MEMBER ready' in rd(mo); mp.kill(); mp.wait(); ma, mer = rd(mo), rd(mo + '.err')
    ok_a = ready and 'OWN card' not in ma + mer and exps_over(mer) >= 45
    log('EC6a: the member ready %s in %.1f s; OWN card lines %d; expert tensors overridden %d; CUDA0 model buffer %.2f MiB' % (ready, time.time() - t0, (ma + mer).count('OWN card'), exps_over(mer), cuda0_model(mer)))
    ho = F('EC6b.txt'); guard(GB + 1.0, 'the head EC6b'); t0 = time.time(); np_ = free_port()
    hp = subprocess.Popen([ARGS.exe, 'head', ARGS.model, '25', '3', ho, '127.0.0.1:%d' % np_], stdout=open(ho + '.stdout', 'w'), stderr=open(ho + '.err', 'w'), env=clean_env({'MT_BLOCK_PAUSE_MAX_S': '5'})); PROCS.append(hp)
    while time.time() - t0 < 180 and hp.poll() is None and not re.search(r'CUDA0 model buffer size', rd(ho + '.err')): time.sleep(0.3)
    time.sleep(2.0)
    if hp.poll() is None: hp.kill()
    hp.wait(); her, hs_ = rd(ho + '.err'), rd(ho)
    ok_b = 'OWN card' not in her + hs_ and exps_over(her) >= 75 and cuda0_model(her) > 0
    log('EC6b: the head stopped after %.1f s (exit %s); OWN card lines %d; expert tensors overridden %d; CUDA0 model buffer %.2f MiB' % (time.time() - t0, hp.returncode, (her + hs_).count('OWN card'), exps_over(her), cuda0_model(her)))
    result('EC6', ok_a and ok_b, 'the member %s, the head %s' % ('as round 145' if ok_a else 'NOT as round 145', 'as round 145' if ok_b else 'NOT as round 145'))
n_ok = sum(1 for _, ok in RESULTS if ok)
log('SUMMARY %d of %d' % (n_ok, len(RESULTS)))
sys.exit(0 if n_ok == len(RESULTS) and RESULTS else 1)
