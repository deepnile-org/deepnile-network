# M250: the member's copies for the pipeline (docs\write-correct-spec.md section 10.5; PL4, PL7), over MTB2 directly.
# A member of the 35B's layers 25-39 (its part file, on the CPU, as the block suite's members). (M250c: the 0.8B, M250b's
# first member, has no layer parts in mt-block: every part ran the whole model there, round M251.)
#   1 plain (the reference): steps at pos 0, 9, 18, 27 (9 rows each) -> a0 a1 a2 a3
#   2 a rollback into the OLDER step in flight (section 10.3's mismatch): pos 0 (R0), the two in flight at 9 (R1) and 18
#     (X: junk), then pos 9 again (R1), 18 (R2), 27 (R3): its answers equal a1 a2 a3 byte for byte (PL4)
#   3 the same rollback with other rows (R1b at 9): equal to a fresh session given R0, R1b, R2 (PL4)
#   4 the bonus case (back to the LATEST step's start, 18): the answers a2 a3
#   5 the control: a member with MT_BLOCK_INFLIGHT 1 (today's): the rollback of 2 into the older step is refused
#     (ERROR), since its recurrent layers keep no state for an older call: why the copies exist
#   6 HELLO_OK says inflight 2 (and 1 for the control)
#   7 (M250b's fault) rollbacks one after another in one session: into the older step twice, then the latest's
#     (and 3 runs in the slot's fourth session: the copy replaced is the smallest tag, whatever came before)
#   python test_pipe_member.py EXE
import argparse, json, os, random, socket, struct, subprocess, sys, time
TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))   # the source tree's root, found from this file's place
ap = argparse.ArgumentParser(); ap.add_argument('exe'); ap.add_argument('--model', default=os.path.join(TREE, r'models\Qwen3.6-35B-A3B-part25-40.gguf')); ap.add_argument('--split', type=int, default=25)
ap.add_argument('--part', default='25:40', help='LLAMA_MT_PART_LAYERS of the part file (empty: a whole model file)')   # M250c: the 0.8B has no parts in mt-block (M251)
A = ap.parse_args()
HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(HERE, 'pipe-member-' + time.strftime('%H%M%S')); os.makedirs(OUT, exist_ok=True)
RES = []; procs = []
def check(name, ok, detail=''): RES.append((name, ok)); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def hdr2(t, mid=0, pos0=0, n=0, nb=0): return b'MTB2' + struct.pack('<HHIiII', 2, t, mid, pos0, n, nb)
def recv_n(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError('closed')
        b += c
    return b
class Mem:
    def __init__(self, port, inflight):
        self.port = port; e = dict(os.environ); e['MT_BLOCK_INFLIGHT'] = str(inflight)
        if A.part: e.update({'LLAMA_MT_PART_LAYERS': A.part, 'LLAMA_MT_PART': '4:%d' % A.split})
        self.out = os.path.join(OUT, 'member-%d.txt' % inflight)
        self.p = subprocess.Popen([A.exe, 'member', A.model, str(A.split), str(port)], stdout=open(self.out, 'w'), stderr=open(self.out + '.err', 'w'), env=e); procs.append(self.p)
        t0 = time.time()
        while time.time() - t0 < 240 and self.p.poll() is None and 'MEMBER ready' not in open(self.out).read(): time.sleep(0.5)
        import re
        s = open(self.out).read(); self.ready = 'MEMBER ready' in s
        m = re.search(r'block ([0-9a-f]{32})', s); self.block = m.group(1) if m else ''
        m = re.search(r'layers (\d+)-(\d+), width (\d+)', s); self.split, self.last, self.width = (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (A.split, 0, 0)
    def session(self, inst):
        s = socket.create_connection(('127.0.0.1', self.port), timeout=30); s.settimeout(60)
        js = json.dumps({'v': 2, 'model': self.block, 'split': self.split, 'last': self.last, 'n_embd': self.width, 'inst': inst, 'intent': 'join'}).encode()
        s.sendall(hdr2(1, 1, 0, 0, len(js)) + js)
        h = recv_n(s, 24); _, t, mid, pos0, n, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(s, nb)
        return s, t, (json.loads(body.decode()) if t == 2 else body.decode(errors='replace'))
def rows(seed, n, width):
    r = random.Random(seed); return struct.pack('<%df' % (n * width), *[r.uniform(-1, 1) for _ in range(n * width)])
class Sess:
    def __init__(self, m, inst): self.m = m; self.s, self.t, self.j = m.session(inst); self.mid = 10
    def send(self, pos0, data, n):   # a STEP; does not wait (several in flight)
        self.mid += 1; self.s.sendall(hdr2(3, self.mid, pos0, n, len(data)) + data); return self.mid
    def take(self, n):   # the next answer: (type, the rows' bytes)
        h = recv_n(self.s, 24); _, t, mid, pos0, nn, nb = struct.unpack('<HHIiII', h[4:]); body = recv_n(self.s, nb)
        if t != 4: return t, body
        return t, body[len(body) - n * self.m.width * 4:]   # (the answer's head: the member's time and queue)
    def close(self):
        try: self.s.sendall(hdr2(6)); self.s.close()
        except Exception: pass
try:
    M = Mem(52611, 2)
    check('the member starts with MT_BLOCK_INFLIGHT 2', M.ready, '(block %s, layers %d-%d, width %d)' % (M.block[:8], M.split, M.last, M.width))
    if not M.ready: raise SystemExit
    W, N = M.width, 9
    R0, R1, R2, R3, X, R1b = (rows(s, N, W) for s in (5, 1, 2, 3, 99, 11))
    # (a base step at pos 0 first: a rollback to pos 0 is a full wipe, possible without any copy; the steps in flight are at 9 and 18)
    a = Sess(M, 'pm-a'); check('HELLO_OK says inflight 2', a.t == 2 and a.j.get('inflight') == 2, '(%s)' % (a.j.get('inflight') if a.t == 2 else a.j))
    for pos, r in ((0, R0), (9, R1), (18, R2), (27, R3)): a.send(pos, r, N)
    a0, a1, a2, a3 = (a.take(N)[1] for _ in range(4)); a.close()
    b = Sess(M, 'pm-b'); b.send(0, R0, N); b.send(9, R1, N); b.send(18, X, N); b.take(N); b.take(N); b.take(N)
    for pos, r in ((9, R1), (18, R2), (27, R3)): b.send(pos, r, N)
    got = [b.take(N) for _ in range(3)]; b.close()
    check('2 a rollback into the older step in flight: the same answers (PL4)', all(t == 4 for t, _ in got) and [x for _, x in got] == [a1, a2, a3],
          '(%s)' % ', '.join('same' if x == y else ('type %d' % t if t != 4 else 'DIFFERS') for (t, x), y in zip(got, [a1, a2, a3])))
    c = Sess(M, 'pm-c')
    for pos, r in ((0, R0), (9, R1b), (18, R2)): c.send(pos, r, N)
    c0, c1, c2 = (c.take(N)[1] for _ in range(3)); c.close()
    d = Sess(M, 'pm-d'); d.send(0, R0, N); d.send(9, R1, N); d.send(18, X, N); d.take(N); d.take(N); d.take(N)
    d.send(9, R1b, N); d.send(18, R2, N); gd = [d.take(N) for _ in range(2)]; d.close()
    check('3 the same rollback with other rows: equal to a fresh session given them (PL4)', [x for _, x in gd] == [c1, c2], '(%s)' % ', '.join('same' if x == y else 'DIFFERS' for (_, x), y in zip(gd, [c1, c2])))
    e = Sess(M, 'pm-e'); e.send(0, R0, N); e.send(9, R1, N); e.send(18, X, N); e.take(N); e.take(N); e.take(N)
    e.send(18, R2, N); e.send(27, R3, N); ge = [e.take(N) for _ in range(2)]; e.close()
    check("4 the bonus case (back to the latest step's start): the same answers", [x for _, x in ge] == [a2, a3], '(%s)' % ', '.join('same' if x == y else 'DIFFERS' for (_, x), y in zip(ge, [a2, a3])))
    # 7 (M250b's fault): rollbacks one after another in one session, into the older step twice, then the latest's
    g = Sess(M, 'pm-g'); g.send(0, R0, N); g.send(9, R1, N); g.send(18, X, N); [g.take(N) for _ in range(3)]
    g.send(9, R1, N); g.send(18, X, N); [g.take(N) for _ in range(2)]
    g.send(9, R1, N); g.send(18, R2, N); g.send(27, X, N); g1 = [g.take(N) for _ in range(3)]
    g.send(27, R3, N); g1.append(g.take(N)); g.close()
    want = [a1, a2, None, a3]
    check('7 rollbacks one after another (older, older, latest): the same answers', all(t == 4 for t, _ in g1) and all(w is None or x == w for (_, x), w in zip(g1, want)),
          '(%s)' % ', '.join('-' if w is None else ('same' if x == w else ('type %d' % t if t != 4 else 'DIFFERS')) for (t, x), w in zip(g1, want)))
    M.p.kill(); time.sleep(1.5)
    M1 = Mem(52612, 1)
    f = Sess(M1, 'pm-f'); check('6 the control member says inflight 1', f.t == 2 and f.j.get('inflight') == 1)
    f.send(0, R0, N); f.send(9, R1, N); f.send(18, X, N); f.take(N); f.take(N); f.take(N)
    f.send(9, R1, N); tf, _ = f.take(N); f.close()
    check('5 the control (inflight 1): the rollback into the older step is refused', tf == 5, '(reply type %d)' % tf)
finally:
    for p in procs:
        try: p.kill()
        except Exception: pass
k = sum(1 for _, ok in RES if ok); print('== %d of %d checks pass (out: %s)' % (k, len(RES), OUT))
if RES and k == len(RES): print('ALL PASS')
