# The stage's advance from 05.8's means (docs\update-trust-spec.md 4c "Advancing, exactly"; open item B.47 (e)).
# Made-up means.json files and unsigned targets in a temporary folder OUTSIDE the repository; no key, nothing signed.
# Runs with tools\release\.venv's Python:
#   tools\release\.venv\Scripts\python.exe tools\release\test_advance.py
# AV1 N within 1.1 x N-1 on all four, the hold passed: the figures printed, the next stage written, stage_since renewed
# AV2 N's crashes 1.2 x N-1's: REFUSED (exit 2), no file, the point named
# AV3 a spoiled item and a w = 0 item skipped; one swarm in two files counted once; a hostile swarm alone moves no median
# AV4 no figure for N-1: REFUSED; with --override: written, the reason in every target's custom.override
# AV5 the hold: 23 h: REFUSED; a T with no stage_since: REFUSED
# AV6 a stage not right after T's (0.01 -> 1.0, 0.10 -> 0.01): REFUSED
# AV7 the p99 by buckets: exact cases (and "over 32 s")
import io, json, os, shutil, sys, tempfile, contextlib
from datetime import datetime, timedelta, timezone
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import dn_release as R

RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
T = tempfile.mkdtemp(prefix='dn-advance-')
assert not os.path.abspath(T).lower().startswith(R.REPO.lower()), 'the temporary folder must be outside the repository'
def run(*a):
    b = io.StringIO()
    with contextlib.redirect_stdout(b): rc = R.main(list(a))
    return rc, b.getvalue()
def means(name, swarms):   # swarms: {key: [[rel, c, est, w, spoiled], ...]}
    p = os.path.join(T, name)
    json.dump({'epoch': 101, 't': 0, 'swarms': {k: {'now': [], 'last': {'epoch': 100, 'items': v}} for k, v in swarms.items()}}, open(p, 'w'))
    return p
def items(rel, crash, fail, mism, buckets, dev=1.0):   # buckets: {bucket index: fraction}
    out = [[rel, 1, crash, 0.5, 0], [rel, 2, fail, 0.5, 0], [rel, 3, mism, 0.5, 0], [rel, 20, dev, 0.5, 0]]
    out += [[rel, 4 + i, f, 0.5, 0] for i, f in buckets.items()]
    return out
N, O = R.rel_code('1.2.3'), R.rel_code('1.2.2')
B = {6: 0.5, 7: 0.495, 8: 0.005}   # p99 under 256 ms (bucket 7: [128, 256))
def targets(stage='0.01', since_h=30.0, drop_since=False):
    f = os.path.join(T, 'f.bin'); open(f, 'wb').write(b'x')
    p = os.path.join(T, 'targets-%s-%s.json' % (stage, since_h))
    rc, o = run('targets', '--files', 'mt-node.exe=' + f, '--version', '1.2.3', '--pv', '1', '--stage', stage, '--out', p)
    assert rc == 0, o
    d = json.load(open(p))
    for tf in d['signed']['targets'].values():
        c = tf['custom']
        if drop_since: c.pop('stage_since', None)
        else: c['stage_since'] = (datetime.now(timezone.utc) - timedelta(hours=since_h)).isoformat()
    json.dump(d, open(p, 'w')); return p
def custom(p): return [tf['custom'] for tf in json.load(open(p))['signed']['targets'].values()]

try:
    # AV1
    m = means('m1.json', {'aaaa-0-9': items(N, 0.031, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B),
                          'bbbb-10-19': items(N, 0.029, 3.8, 0.4, B) + items(O, 0.030, 3.9, 0.5, B)})
    out = os.path.join(T, 'av1.json')
    rc, o = run('advance', '--old', targets(), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2')
    c = custom(out) if os.path.exists(out) else [{}]
    check('AV1', rc == 0 and c[0].get('stage') == '0.10' and 'override' not in c[0] and 'under 256 ms' in o and 'crashes a device-hour' in o
          and (datetime.now(timezone.utc) - datetime.fromisoformat(c[0]['stage_since'])).total_seconds() < 60, 'rc %s' % rc)
    # AV2
    m = means('m2.json', {'aaaa-0-9': items(N, 0.036, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B)})
    out = os.path.join(T, 'av2.json')
    rc, o = run('advance', '--old', targets(), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2')
    check('AV2', rc == 2 and not os.path.exists(out) and 'crashes a device-hour: N 0.036 above' in o, 'rc %s: %s' % (rc, o.strip().splitlines()[-1][:160]))
    # AV3: swarm aaaa in two files (one with a spoiled crash item and a w = 0 failed item); a hostile swarm cccc with 50 crashes
    s1 = items(N, 0.030, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B); s1[0] = [N, 1, 59.0, 0.5, 1]; s1[1] = [N, 2, 999.0, 0.0, 0]
    m1 = means('m3a.json', {'aaaa-0-9': s1})
    m2 = means('m3b.json', {'aaaa-0-9': items(N, 0.030, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B),
                            'bbbb-10-19': items(N, 0.030, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B),
                            'cccc-20-29': items(N, 50.0, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B)})
    sw, ep, sk = R.read_means([m1, m2]); f = R.figures(sw, N)
    check('AV3', sk == 2 and len(sw) == 3 and len(sw['aaaa-0-9'][(N, 1)]) == 1 and abs(f[1] - 0.030) < 1e-9 and abs(f[2] - 4.0) < 1e-9,
          'skipped %d, swarms %d, crashes %s' % (sk, len(sw), f[1]))
    # AV4
    m = means('m4.json', {'aaaa-0-9': items(N, 0.030, 4.0, 0.5, B)})
    out = os.path.join(T, 'av4.json')
    rc, o = run('advance', '--old', targets(), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2')
    ok1 = rc == 2 and not os.path.exists(out) and 'no figure for N-1' in o
    rc, o = run('advance', '--old', targets(), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2', '--override', 'N-1 had no swarm yet')
    c = custom(out) if os.path.exists(out) else [{}]
    check('AV4', ok1 and rc == 0 and all(x.get('override') == 'N-1 had no swarm yet' for x in c) and 'OVERRIDE' in o, 'rc %s' % rc)
    # AV5
    m = means('m5.json', {'aaaa-0-9': items(N, 0.030, 4.0, 0.5, B) + items(O, 0.030, 4.0, 0.5, B)})
    out = os.path.join(T, 'av5.json')
    rc1, o1 = run('advance', '--old', targets(since_h=23.0), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2')
    rc2, o2 = run('advance', '--old', targets(drop_since=True), '--stage', '0.10', '--out', out, '--means', m, '--prev', '1.2.2')
    check('AV5', rc1 == 2 and 'under 24 h' in o1 and rc2 == 2 and 'no stage_since' in o2 and not os.path.exists(out), 'rc %s %s' % (rc1, rc2))
    # AV6
    out = os.path.join(T, 'av6.json')
    rc1, o1 = run('advance', '--old', targets('0.01'), '--stage', '1.0', '--out', out, '--means', m, '--prev', '1.2.2')
    rc2, o2 = run('advance', '--old', targets('0.10'), '--stage', '0.01', '--out', out, '--means', m, '--prev', '1.2.2')
    check('AV6', rc1 == 2 and rc2 == 2 and 'not the one right after' in o1 and 'not the one right after' in o2 and not os.path.exists(out), 'rc %s %s' % (rc1, rc2))
    # AV7
    c7 = [R.p99_ms({0: 1.0}) == 2.0, R.p99_ms({3: 0.98, 4: 0.02}) == 32.0, R.p99_ms({3: 0.99, 9: 0.01}) == 16.0,
          R.p99_ms({15: 1.0}) == 65536.0, R.p99_ms({}) is None, R.p99_ms({2: 2.0, 5: 0.02}) == 8.0,   # 2.0 + 0.02: normalised
          R.fmt(65536.0, True) == 'over 32 s']
    check('AV7', all(c7), str(c7))
finally:
    shutil.rmtree(T, ignore_errors=True)
print('%s: %d of %d' % ('ALL PASS' if all(RES) else 'FAIL', sum(RES), len(RES)))
sys.exit(0 if all(RES) else 1)
