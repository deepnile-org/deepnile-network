# The release check (docs\integrity-spec.md 10.15, KIND-I6; plan 06's round 06.3, 17 Nov 2026; plan 05's signed updates
# run it as a step before signing). Two mt-block binaries, each from its own folder (its working directory there: its own
# llama.dll and ggml*.dll, never the other's), each run as one member alone with a head of the same binary, the way the
# block suite runs them, on the suite's model (LAB_SUITE_MODEL, LAB_SUITE_PART as run_suite.py reads them), on three texts:
# the suite's reference prompt for 128 and for 64 words of answer, and the long-context text (long-context.txt beside this
# file: made once by a rule, --make-long, and committed; its SHA-256 is in its first line and here). For each text it prints
# SAME or DIFFERS at char k, then both kinds' numerics version n<N>, and exits by 10.15's table:
#   0 release: SAME on all three (N unchanged or raised), or DIFFERS with N raised;
#   1 refused: DIFFERS with N unchanged (or lowered), or DIFFERS when either kind has no n<N> (a binary before 06.3: by the
#     bytes alone);
#   2 not run: the long-context file changed or cut, a binary that cannot run (a missing DLL), a text that did not come out
#     whole, the long text longer than the context. Never "SAME" then.
# A text that DIFFERS is a quality change: the founder hears which text and which character before any release goes.
# Every model process starts under the lab's memory guard (memguard.py: never a page file under a model).
#   python -I release_check.py --old C:\...\mt-block-A.exe --new C:\...\mt-block-B.exe [--old-dir D] [--new-dir D]
#                              [--kind cpu|card] [--out DIR]
#   python -I release_check.py --make-long     (writes long-context.txt once; refuses if it exists)
#   python -I release_check.py --selfcheck     (the exit table and the long text's rule, no model: seconds)
import argparse, atexit, hashlib, os, re, socket, struct, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
LONG_FILE = os.path.join(HERE, 'long-context.txt')
LONG_WORDS = 512   # 10.15 said 2,048 words: a member's session and the head hold 2048 positions (make_ctx, MT_BLOCK_CTX), and
                   # made-up words of 2-4 syllables take about 2-3 positions each; 512 words fill about 1,000-1,500 (NOT
                   # VERIFIED before its first run: a text that does not fit is exit 2, said)
LONG_SHA = 'b16c195353efee7b30e9e074d17ddd397beadacb346488581bcd7becc9e3d73c'   # long-context.txt's text (after its first line), made 17 Nov
# 64 consonant-vowel syllables: the rule's table (10.15)
SYL = [c + v for c in 'bdfgklmnprstvzhy' for v in 'aeio']

def long_text():   # word i: 2-4 syllables, each choice a byte of SHA-256("DNILE-LONG1" | i as u32 LE); 16 words a line
    words = []
    for i in range(LONG_WORDS):
        h = hashlib.sha256(b'DNILE-LONG1' + struct.pack('<I', i)).digest()
        words.append(''.join(SYL[h[1 + k] % 64] for k in range(2 + h[0] % 3)))
    return ''.join(w + ('\n' if (i + 1) % 16 == 0 else ' ') for i, w in enumerate(words))

def make_long():
    if os.path.exists(LONG_FILE): print('STOP: %s exists (made once, committed)' % LONG_FILE); return 2
    t = long_text(); hx = hashlib.sha256(t.encode('ascii')).hexdigest()
    open(LONG_FILE, 'w', encoding='ascii', newline='\n').write('# DNILE-LONG1 sha256 %s (made by release_check.py --make-long: %d words; it means nothing, it fills the cache)\n%s' % (hx, LONG_WORDS, t))
    print('wrote %s: %d words, %d bytes, SHA-256 %s' % (LONG_FILE, LONG_WORDS, len(t), hx)); return 0

def read_long():   # the text, or None when the file is not the rule's (changed, cut, another version)
    try: raw = open(LONG_FILE, 'rb').read().decode('ascii').replace('\r\n', '\n')   # (a checkout that writes CRLF changes nothing)
    except Exception: return None
    first, _, text = raw.partition('\n')
    m = re.match(r'# DNILE-LONG1 sha256 ([0-9a-f]{64}) ', first)
    hx = hashlib.sha256(text.encode('ascii')).hexdigest()
    return text if m and m.group(1) == hx == LONG_SHA else None

def first_diff(a, b):
    for k in range(min(len(a), len(b))):
        if a[k] != b[k]: return k
    return min(len(a), len(b))

def n_of(kind):   # the numerics version a kind ends with, or None (a binary before 06.3)
    m = re.search(r'\| n(\d+)$', kind or ''); return int(m.group(1)) if m else None

def decide(same, n_old, n_new):   # 10.15's table: -> (exit code, meaning)
    if all(same):
        if n_old is not None and n_new is not None and n_new < n_old: return 1, 'the bytes are the same but N went down (%d to %d): refused' % (n_old, n_new)
        return 0, 'release: the same bytes%s' % ('' if n_old is None or n_new is None else (', N unchanged' if n_new == n_old else ', N raised (a cautious raise costs twins for a while)'))
    if n_old is None or n_new is None: return 1, 'refused: the bytes differ and a kind has no numerics version (judged by the bytes alone)'
    if n_new > n_old: return 0, 'release: the bytes differ and N was raised (%d to %d): the new kind meets no old twin until decision 93\'s deadline' % (n_old, n_new)
    return 1, 'refused: the bytes differ with N %s (%d to %d): raise MT_BLOCK_NUMERICS first' % ('unchanged' if n_new == n_old else 'lowered', n_old, n_new)

def selfcheck():
    ok = True
    for same, no, nn, want in (([True] * 3, 1, 1, 0), ([True] * 3, 1, 2, 0), ([True, False, True], 1, 2, 0), ([True, False, True], 1, 1, 1),
                               ([True] * 3, None, 1, 0), ([False] * 3, None, 1, 1), ([True] * 3, 2, 1, 1), ([False, True, True], 2, 1, 1)):
        got = decide(same, no, nn)[0]; ok = ok and got == want
        print('decide(%s, %s, %s) = %d (want %d)' % (same, no, nn, got, want))
    for k, w in (('own 0123456789abcdef | chunks 64 | n1', 1), ('CPU x | mt-block v2.28 (round 300c) | chunks 64', None), ('own x | n12', 12)):
        ok = ok and n_of(k) == w
    t = long_text(); words = t.split()
    ok = ok and len(words) == LONG_WORDS and all(2 <= len(w) // 2 <= 4 for w in words)
    lt = read_long(); print('long-context.txt: %s' % ('the rule\'s (SHA-256 %s)' % LONG_SHA if lt is not None else 'MISSING OR CHANGED'))
    ok = ok and lt == t
    print('selfcheck %s' % ('ok' if ok else 'FAILED')); return 0 if ok else 1

PROCS = []
def kill_all():
    for p in PROCS:
        try: p.kill()
        except Exception: pass
atexit.register(kill_all)

def free_port(lo=46100, hi=46999):   # the lab's test ports (30000-48999; Windows' dynamic range starts at 49152)
    for p in range(lo, hi):
        s = socket.socket()
        try: s.bind(('127.0.0.1', p)); return p
        except OSError: pass
        finally: s.close()
    raise RuntimeError('no free port')

def run_one(tag, exe, folder, kind, out, texts):   # -> (texts dict or None, its kind, why)
    from memguard import guard
    model = os.environ.get('LAB_SUITE_MODEL', os.path.join(TREE, r'models\Qwen3.6-35B-A3B-UD-Q4_K_XL-MTP.gguf'))
    part = os.environ.get('LAB_SUITE_PART', os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf'))
    part_layers = os.environ.get('LAB_SUITE_PART_LAYERS', '25:40')
    member_gb = float(os.environ.get('LAB_SUITE_MEMBER_GB', '9')); head_gb = float(os.environ.get('LAB_SUITE_HEAD_GB', '15'))
    e = dict(os.environ); e.update({'LLAMA_MT_PART': '4:25', 'MT_BLOCK_SHARE_WEIGHTS': os.environ.get('LAB_SUITE_SHARE', '1')})
    if part_layers: e['LLAMA_MT_PART_LAYERS'] = part_layers
    he = dict(os.environ); he['MT_BLOCK_FLUSH'] = '1'
    if kind == 'card': e.update({'MT_BLOCK_NGL': '99', 'MT_BLOCK_EXPERTS_CPU': '0'}); he['MT_BLOCK_HEAD_NGL'] = '0'   # the card's kind: the heads on the CPU (round 296b)
    port = free_port(); mo = os.path.join(out, tag + '-member.txt')
    guard(member_gb, 'member ' + tag)
    p = subprocess.Popen([exe, 'member', part, '25', str(port)], cwd=folder, env=e, stdout=open(mo, 'w'), stderr=open(mo + '.err', 'w')); PROCS.append(p)
    t0 = time.time()
    while time.time() - t0 < 240 and 'MEMBER ready' not in open(mo, errors='replace').read() and p.poll() is None: time.sleep(0.5)
    log = open(mo, errors='replace').read()
    if 'MEMBER ready' not in log:
        p.kill(); return None, '', 'the member did not start (exit %s): %s' % (p.poll(), (open(mo + '.err', errors='replace').read().strip().splitlines() or ['no message'])[-1][:120])
    km = re.search(r'^MEMBER kind: (.*)$', log, re.M); kd = km.group(1).strip() if km else ''
    got = {}
    for name, n_gen, prompt in texts:
        ho = os.path.join(out, '%s-%s.txt' % (tag, name)); env = dict(he)
        if prompt: env['MT_BLOCK_PROMPT_FILE'] = prompt
        guard(head_gb, 'head %s %s' % (tag, name))
        h = subprocess.Popen([exe, 'head', model, '25', str(n_gen), ho, str(port)], cwd=folder, env=env, stdout=open(ho + '.stdout', 'w'), stderr=open(ho + '.err', 'w')); PROCS.append(h)
        try: rc = h.wait(900)
        except subprocess.TimeoutExpired: h.kill(); rc = None
        s = open(ho, encoding='utf-8', errors='replace').read() if os.path.exists(ho) else ''
        if 'longer than this conversation\'s context' in s: p.kill(); return None, kd, 'the %s text does not fit the context (the head refused it): make the long text shorter' % name
        i = s.find('\nTEXT ')
        if rc != 0 or i < 0 or not s[i + 6:].strip(): p.kill(); return None, kd, 'the head of %s gave no whole text (exit %s)' % (name, rc)
        got[name] = s[i + 6:]
    p.kill(); time.sleep(1.5)
    return got, kd, ''

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--old'); ap.add_argument('--new'); ap.add_argument('--old-dir'); ap.add_argument('--new-dir')
    ap.add_argument('--kind', default='cpu', choices=['cpu', 'card']); ap.add_argument('--out', default=os.path.join(TREE, r'results\release-check'))
    ap.add_argument('--make-long', action='store_true'); ap.add_argument('--selfcheck', action='store_true')
    a = ap.parse_args()
    if a.make_long: return make_long()
    if a.selfcheck: return selfcheck()
    if not a.old or not a.new: print('usage: --old EXE --new EXE (or --make-long, --selfcheck)'); return 2
    lt = read_long()
    if lt is None: print('NOT RUN: %s is missing or not the rule\'s text (SHA-256 %s): exit 2' % (LONG_FILE, LONG_SHA)); return 2
    out = os.path.join(a.out, time.strftime('%H%M%S')); os.makedirs(out, exist_ok=True)
    lp = os.path.join(out, 'long-prompt.txt'); open(lp, 'w', encoding='ascii', newline='\n').write(lt)
    texts = [('128', 128, None), ('64', 64, None), ('long', 64, lp)]
    res = {}
    for which, exe, d in (('old', a.old, a.old_dir), ('new', a.new, a.new_dir)):
        exe = os.path.abspath(exe); folder = os.path.abspath(d) if d else os.path.dirname(exe)
        if not os.path.exists(exe): print('NOT RUN: %s does not exist: exit 2' % exe); return 2
        got, kd, why = run_one(which, exe, folder, a.kind, out, texts)
        print('%s: %s from %s; its kind "%s"' % (which, os.path.basename(exe), folder, kd))
        if got is None: print('NOT RUN: %s: %s: exit 2' % (which, why)); return 2
        res[which] = (got, kd)
    same = []
    for name, _, _ in texts:
        x, y = res['old'][0][name], res['new'][0][name]; same.append(x == y)
        print('text %-4s: %s' % (name, 'SAME' if x == y else 'DIFFERS at char %d' % first_diff(x, y)))
    n_old, n_new = n_of(res['old'][1]), n_of(res['new'][1])
    print('numerics: old %s, new %s' % ('n%d' % n_old if n_old is not None else 'none (before 06.3)', 'n%d' % n_new if n_new is not None else 'none (before 06.3)'))
    rc, why = decide(same, n_old, n_new)
    print('exit %d: %s%s' % (rc, why, '' if all(same) else ' (a text that differs is a quality change: the founder hears it first)'))
    return rc

if __name__ == '__main__':
    sys.exit(main())
