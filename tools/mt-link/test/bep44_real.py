r"""Round 388 (27 Nov 2026; open item B.52 (i) and (l)): BEP 44 on the real BitTorrent DHT, from this PC only, with
tools\mt-link\out\bep44-probe-r388.exe (mt-node v9.6o's own DHT code and directory-spec 10.11's 736-byte record; see
bep44_probe.cpp). Two probes a run, A the writer and B the reader, each with its own throwaway key and port.

  python bep44_real.py check    --out DIR   the probe against fake_dht.py on 127.0.0.1 (nothing leaves this PC)
  python bep44_real.py support  --out DIR   [--n 16]          A puts N records (N targets), B gets each at once; 4 control gets
  python bep44_real.py lifetime --out DIR   [--n 4] [--at 1,10,30,60,120]   A puts N records once and stops; B gets them at the minutes given
  python bep44_real.py rate     --out DIR   [--minutes 60] [--every 30]      A puts one record once and stops; B gets it every 30 s

DIR gets RUN.jsonl (every answer, no address), RUN.txt (the summary); DIR\files gets the keys, each probe's own output
(RUN-A.out, RUN-B.out) and its raw answers with addresses (RUN-A.raw, RUN-B.raw): keep DIR\files out of any commit.
"""
import json, os, queue, subprocess, sys, threading, time, statistics, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, '..', 'out', 'bep44-probe-r388.exe')
PORTS = {'check': (47131, 47132), 'support': (47101, 47102), 'lifetime': (47111, 47112), 'rate': (47121, 47122)}
DAY_OFF = {'check': 0, 'support': 0, 'lifetime': 100, 'rate': 200}


def key_pk(path):
    return subprocess.run([EXE, '--key', path, '--show'], capture_output=True, text=True, check=True).stdout.strip()


class Probe:
    def __init__(self, name, key, peer_pk, port, files, run, extra=()):
        self.name = name; self.q = queue.Queue()
        self.outf = open(os.path.join(files, '%s-%s.out' % (run, name)), 'a', encoding='utf-8')
        self.p = subprocess.Popen([EXE, '--key', key, '--peer', peer_pk, '--port', str(port), '--raw', os.path.join(files, '%s-%s.raw' % (run, name))] + list(extra),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.outf.write(line); self.outf.flush()
            if line.startswith('R388 '):
                try: self.q.put(json.loads(line[5:]))
                except ValueError: pass
        self.q.put({'ev': 'exit'})

    def send(self, line):
        self.p.stdin.write(line + '\n'); self.p.stdin.flush()

    def wait(self, pred, timeout):
        end = time.time() + timeout
        while time.time() < end:
            try: m = self.q.get(timeout=max(0.1, end - time.time()))
            except queue.Empty: break
            if pred(m): return m
            if m.get('ev') == 'exit': return None
        return None

    def op(self, line, timeout=90):
        tag = line.split()[-1]; self.send(line)
        return self.wait(lambda m: m.get('tag') == tag and 'op' in m, timeout)

    def close(self):
        try: self.send('quit')
        except OSError: pass
        try: self.p.wait(timeout=60)
        except subprocess.TimeoutExpired: self.p.kill()
        self.outf.close()


def start_pair(run, out, extra=()):
    files = os.path.join(out, 'files'); os.makedirs(files, exist_ok=True)
    ka, kb = os.path.join(files, 'keyA.key'), os.path.join(files, 'keyB.key')
    pa, pb = key_pk(ka), key_pk(kb)
    porta, portb = PORTS[run]
    a = Probe('A', ka, pb, porta, files, run, extra); b = Probe('B', kb, pa, portb, files, run, extra)
    return a, b


def started(p, log, timeout=60):
    s = p.wait(lambda m: m.get('ev') == 'start', 20); log(p.name, s)
    r = p.wait(lambda m: m.get('ev') == 'ready', timeout); log(p.name, r if r else {'ev': 'not ready', 'after_s': timeout})
    return s is not None and r is not None and s.get('portmap') == 0


def today():
    return int(time.time()) // 86400


def logger(out, run):
    jf = open(os.path.join(out, run + '.jsonl'), 'a', encoding='utf-8')
    def log(who, m):
        rec = {'t': round(time.time(), 2), 'who': who}; rec.update(m or {'none': 1})
        jf.write(json.dumps(rec) + '\n'); jf.flush()
        return m
    return log, jf


def med(xs):
    xs = [x for x in xs if x is not None and x >= 0]
    return ('%.2f' % statistics.median(xs)) if xs else '-'


def rng(xs):
    xs = [x for x in xs if x is not None and x >= 0]
    return ('%.2f-%.2f' % (min(xs), max(xs))) if xs else '-'


def merge(dicts):
    o = {}
    for d in dicts:
        for k, v in (d or {}).items(): o[k] = o.get(k, 0) + v
    return o


def run_support(out, n, check=False):
    run = 'check' if check else 'support'
    extra = ()
    fake = None
    if check:   # three fake nodes on 127.0.0.1, their log in DIR\files
        files = os.path.join(out, 'files'); os.makedirs(files, exist_ok=True)
        fake = subprocess.Popen([sys.executable, os.path.join(HERE, 'fake_dht.py'), '47141,47142,47143'], cwd=files, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1.5)
        extra = ('--boot', '127.0.0.1:47141,127.0.0.1:47142,127.0.0.1:47143', '--ready', '3')
    log, jf = logger(out, run)
    a, b = start_pair(run, out, extra)
    ok = started(a, log) and started(b, log)
    d0 = today() + DAY_OFF[run]; puts, gets, nulls = [], [], []
    if ok:
        for i in range(n):
            tag = 's%02d' % i
            pm = log('A', a.op('put %d %s' % (d0 + i, tag))); puts.append(pm)
            gm = log('B', b.op('get %d %s' % (d0 + i, tag))); gets.append(gm)
            time.sleep(1)
        for i in range(4):
            nulls.append(log('B', b.op('null n%d' % i)))
    for p in (a, b):
        p.send('stat'); log(p.name, p.wait(lambda m: m.get('ev') == 'stat', 10))
        p.close()
    if fake: fake.kill()
    jf.close()
    summary(out, run, ok, puts, gets, nulls)


def summary(out, run, ok, puts, gets, nulls):
    L = []
    L.append('Round 388, %s: %s' % (run, 'both probes ready (portmap=0 in both start lines)' if ok else 'NOT READY'))
    good = [(p, g) for p, g in zip(puts, gets) if p and g and 'error' not in p and 'error' not in g]
    L.append('records: %d put and got back (of %d)' % (len(good), len(puts)))
    for p, g in good:
        ov = len(set(p.get('dest_ids', [])) & set(g.get('ids8', [])))
        L.append('  %s put: lookup %.2f s, asked %d, answered %d, failed %d, tokens %d; put to %d: ok %d, error %d %s, silent %d (last answer %.2f s after)'
                 % (p['tag'], p['lookup_s'], p['asked'], p['answered'], p['failed'], p['tok'], p['dest'], p['put_ok'], p['put_err'], p.get('put_errors', {}), p['put_silent'], p['put_last_s']))
        L.append('  %s get: lookup %.2f s, first item %.2f s, asked %d, answered %d, failed %d; holders %d (of the 8 closest that answered: %d, %s); the 8 closest the put\'s 8: %d; got %d opened %d (%d bytes); errors %s'
                 % (g['tag'], g['lookup_s'], g['first_item_s'], g['asked'], g['answered'], g['failed'], g['holders'], g['holders8'], g['h8'], ov, g['got'], g['opened'], g['got_bytes'], g.get('errors', {})))
    if good:
        P = [p for p, g in good]; G = [g for p, g in good]
        L.append('put: lookup median %s s (%s), put answers by %s s after (median), puts taken %d of %d sent (%.0f%%), refused %d, silent %d; errors in the gets before the puts %s'
                 % (med([p['lookup_s'] for p in P]), rng([p['lookup_s'] for p in P]), med([p['put_last_s'] for p in P]), sum(p['put_ok'] for p in P), sum(p['dest'] for p in P),
                    100.0 * sum(p['put_ok'] for p in P) / max(1, sum(p['dest'] for p in P)), sum(p['put_err'] for p in P), sum(p['put_silent'] for p in P), merge(p.get('errors') for p in P)))
        L.append('put errors %s; clients answering the puts\' gets %s' % (merge(p.get('put_errors') for p in P), merge(p.get('clients') for p in P)))
        L.append('get: lookup median %s s (%s), first item median %s s (%s); got %d of %d, opened %d of %d; holders8 median %s of 8 (%s), all holders median %s; holding clients %s'
                 % (med([g['lookup_s'] for g in G]), rng([g['lookup_s'] for g in G]), med([g['first_item_s'] for g in G]), rng([g['first_item_s'] for g in G]),
                    sum(g['got'] for g in G), len(G), sum(g['opened'] for g in G), len(G), med([g['holders8'] for g in G]), rng([g['holders8'] for g in G]), med([g['holders'] for g in G]), merge(g.get('clients_holding') for g in G)))
    for m in nulls:
        if m: L.append('  control %s: lookup %.2f s, answered %d, failed %d, tokens %d, holders %d, errors %s' % (m['tag'], m['lookup_s'], m['answered'], m['failed'], m['tok'], m['holders'], m.get('errors', {})))
    open(os.path.join(out, run + '.txt'), 'a', encoding='utf-8').write('\n'.join(L) + '\n')
    print('\n'.join(L), flush=True)


def run_lifetime(out, n, at):
    run = 'lifetime'; log, jf = logger(out, run)
    a, b = start_pair(run, out)
    ok = started(a, log) and started(b, log)
    d0 = today() + DAY_OFF[run]; puts = {}; rows = []
    if ok:
        t0 = time.time()
        for i in range(n):
            tag = 'L%d' % i; puts[i] = log('A', a.op('put %d %s' % (d0 + i, tag)))
        a.send('stat'); log('A', a.wait(lambda m: m.get('ev') == 'stat', 10)); a.close()   # the writer stops: no refresh
        log('run', {'ev': 'writer stopped', 'puts': n})
        open(os.path.join(out, run + '.txt'), 'a', encoding='utf-8').write('Round 388, lifetime: %d records put once at the start (puts taken %s of %s), the writer stopped\n'
                                                                           % (n, [(puts[i] or {}).get('put_ok') for i in puts], [(puts[i] or {}).get('dest') for i in puts]))
        for k, mins in enumerate(at):
            while time.time() < t0 + 60 * mins: time.sleep(5)
            for i in range(n):
                g = log('B', b.op('get %d L%d-%d' % (d0 + i, i, mins)))
                p = puts.get(i) or {}
                if g and 'error' not in g:
                    ov = len(set(p.get('dest_ids', [])) & set(g.get('ids8', [])))
                    hd = len(set(p.get('dest_ids', [])) & set(g.get('hold_ids', []))) if 'hold_ids' in g else -1
                    rows.append('  %3d min after the first put, L%d: holders %d (of the 8 closest that answered: %d, %s; of the put\'s 8: %d), the 8 closest still the put\'s 8: %d, answered %d failed %d, lookup %.2f s, got %d opened %d'
                                % (round((time.time() - t0) / 60), i, g['holders'], g['holders8'], g['h8'], hd, ov, g['answered'], g['failed'], g['lookup_s'], g['got'], g['opened']))
                else: rows.append('  %d min, L%d: no answer' % (mins, i))
                time.sleep(1)
            open(os.path.join(out, run + '.txt'), 'a', encoding='utf-8').write('\n'.join(rows[-n:]) + '\n')
    b.send('stat'); log('B', b.wait(lambda m: m.get('ev') == 'stat', 10)); b.close(); jf.close()
    print('lifetime: %s' % ('ready' if ok else 'NOT READY'), flush=True); print('\n'.join(rows), flush=True)


def run_rate(out, minutes, every):
    run = 'rate'; log, jf = logger(out, run)
    a, b = start_pair(run, out)
    ok = started(a, log) and started(b, log)
    d = today() + DAY_OFF[run]; G = []
    if ok:
        p = log('A', a.op('put %d R' % d)); a.send('stat'); log('A', a.wait(lambda m: m.get('ev') == 'stat', 10)); a.close()
        t0 = time.time(); k = 0
        while time.time() < t0 + 60 * minutes:
            while time.time() < t0 + k * every: time.sleep(0.5)
            G.append(log('B', b.op('get %d R%03d' % (d, k)))); k += 1
    b.send('stat'); log('B', b.wait(lambda m: m.get('ev') == 'stat', 10)); b.close(); jf.close()
    L = ['Round 388, rate: %s; one record put once (taken by %s of %s), then a get every %d s for %d min: %d gets' % ('ready' if ok else 'NOT READY', (p or {}).get('put_ok') if ok else '-', (p or {}).get('dest') if ok else '-', every, minutes, len(G))]
    def part(xs, name):
        xs = [g for g in xs if g and 'error' not in g]
        if not xs: return '%s: none' % name
        return ('%s (%d gets): answered median %s, failed median %s (%s), asked median %s, errors %s, lookup median %s s (%s), holders8 median %s (%s), got %d opened %d'
                % (name, len(xs), med([g['answered'] for g in xs]), med([g['failed'] for g in xs]), rng([g['failed'] for g in xs]), med([g['asked'] for g in xs]), merge(g.get('errors') for g in xs),
                   med([g['lookup_s'] for g in xs]), rng([g['lookup_s'] for g in xs]), med([g['holders8'] for g in xs]), rng([g['holders8'] for g in xs]), sum(g['got'] for g in xs), sum(g['opened'] for g in xs)))
    L.append(part(G[:10], 'the first 10'))
    L.append(part(G[len(G) // 2 - 5:len(G) // 2 + 5], 'the middle 10'))
    L.append(part(G[-10:], 'the last 10'))
    L.append(part(G, 'all'))
    xs = [g for g in G if g and 'bytes_out' in g]
    if xs: L.append('bytes a get (IPv4 and UDP headers counted): out median %s, in median %s; a get every %d s costs %.0f KB out and %.0f KB in an hour, one key'
                    % (med([g['bytes_out'] for g in xs]), med([g['bytes_in'] for g in xs]), every, 3600.0 / every * statistics.median([g['bytes_out'] for g in xs]) / 1000, 3600.0 / every * statistics.median([g['bytes_in'] for g in xs]) / 1000))
    for i, g in enumerate(G):
        if g and 'error' not in g: L.append('  R%03d +%4.1f min: asked %d answered %d failed %d errors %s holders8 %d %s lookup %.2f s got %d bytes out %s in %s' % (i, i * every / 60.0, g['asked'], g['answered'], g['failed'], g.get('errors', {}), g['holders8'], g['h8'], g['lookup_s'], g['got'], g.get('bytes_out', '-'), g.get('bytes_in', '-')))
        else: L.append('  R%03d: no answer' % i)
    open(os.path.join(out, run + '.txt'), 'a', encoding='utf-8').write('\n'.join(L) + '\n')
    print('\n'.join(L[:5]), flush=True)


def run_once(out, of, port, tag):   # a fresh reader (B's key, a new port and a new DHT id): one get of run OF's first record
    run = 'once'; log, jf = logger(out, run)
    files = os.path.join(out, 'files'); os.makedirs(files, exist_ok=True)
    ka, kb = os.path.join(files, 'keyA.key'), os.path.join(files, 'keyB.key')
    c = Probe('C', kb, key_pk(ka), port, files, run + '-' + tag)
    ok = started(c, log); g = None
    if ok: g = log('C', c.op('get %d %s' % (today() + DAY_OFF[of], tag)))
    c.send('stat'); log('C', c.wait(lambda m: m.get('ev') == 'stat', 10)); c.close(); jf.close()
    line = 'Round 388, once %s (run %s\'s record, port %d): %s' % (tag, of, port, 'NOT READY' if not ok else ('no answer' if not g else
           'ids8 %s, holders %s, asked %d answered %d failed %d, got %d opened %d' % (g['ids8'], g['hold_ids'], g['asked'], g['answered'], g['failed'], g['got'], g['opened'])))
    open(os.path.join(out, run + '.txt'), 'a', encoding='utf-8').write(line + '\n'); print(line, flush=True)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('run', choices=['check', 'support', 'lifetime', 'rate', 'once']); ap.add_argument('--out', required=True)
    ap.add_argument('--of', default='rate'); ap.add_argument('--port', type=int, default=47123); ap.add_argument('--tag', default='C1')
    ap.add_argument('--n', type=int, default=0); ap.add_argument('--at', default='1,10,30,60,120'); ap.add_argument('--minutes', type=float, default=60); ap.add_argument('--every', type=float, default=30)
    ap.add_argument('--exe', default=EXE)
    x = ap.parse_args(); os.makedirs(x.out, exist_ok=True); EXE = x.exe
    if x.run == 'check': run_support(x.out, x.n or 2, check=True)
    elif x.run == 'support': run_support(x.out, x.n or 16)
    elif x.run == 'lifetime': run_lifetime(x.out, x.n or 4, [float(v) for v in x.at.split(',')])
    elif x.run == 'rate': run_rate(x.out, x.minutes, x.every)
    else: run_once(x.out, x.of, x.port, x.tag)
