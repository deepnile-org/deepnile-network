# Part 6 of test_mesh.py alone, N times in a row: two nodes that never met (A, B: strict router model, no DHT), each
# linked to C (an open node, found by a hint); C introduces them. A check that depends on timing is repeated, not run
# once: before the fix of 13 Nov (an open test node sends no opener) this part failed 5 to 7 times in 10.
# Each line: the run, ok/FAIL, seconds until A-C, B-C and A-B were up (-1: never), and what each router model ate.
# usage: python3 repeat_part6.py BINARY N        e.g. python3 repeat_part6.py ./mt-node-v64-linux 20
import socket, threading, time, os, subprocess, sys, glob
BIN = sys.argv[1]; N = int(sys.argv[2])
os.environ.pop('MTL_FIXED_PORT', None)
def echo_srv(port):
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(('127.0.0.1', port)); srv.listen(16)
    def run():
        while True:
            c, _ = srv.accept()
            def h(c):
                while True:
                    try: d = c.recv(65536)
                    except OSError: break
                    if not d: break
                    try: c.sendall(d)
                    except OSError: break
                c.close()
            threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
echo_srv(50496)
open('s_mesh2', 'w').write('s_mesh2-secret-0123456789\n')
def node(name, ip, udp, ctl, seeks, router, fixed=False):
    env = dict(os.environ); env['MTL_TEST_PUBLIC'] = '1'
    if router: env['MTL_ROUTER'] = str(router)
    if fixed: env['MTL_FIXED_PORT'] = '1'
    a = [BIN, '--udp', str(udp), '--ctl', f'127.0.0.1:{ctl}', '--stun', 'none', '--dht-boot', 'off', '--secret-file', 's_mesh2', '--bind', ip, '--relay-cache', 'off']
    for s in seeks: a += ['--seek', s]
    return subprocess.Popen(a, stdout=open(name + '.out', 'w'), stderr=subprocess.STDOUT, env=env)
def ctl(port, line):
    for i in range(50):
        try:
            s = socket.create_connection(('127.0.0.1', port)); s.sendall((line + '\n').encode()); r = b''
            while True:
                d = s.recv(8000)
                if not d: break
                r += d
            s.close(); return r.decode().strip()
        except OSError: time.sleep(0.05)
    return ''
def sess(port, name):
    for l in (ctl(port, 'status') or '').splitlines():
        if l.startswith('SESSION ' + name + ' '): return l
    return ''
def up(l): return ': up |' in l and 'via=split' in l
def wait(port, name, pred, t):
    t0 = time.time()
    while time.time() - t0 < t:
        l = sess(port, name)
        if pred(l): return time.time() - t0
        time.sleep(0.05)
    return -1
fails = 0
for k in range(N):
    for f in glob.glob('s_mesh2*.partners'): os.remove(f)
    C = node('C6', '127.0.0.7', 41696, 41796, ['ac c a allow 50496', 'bc c b allow 50496'], 0, fixed=True)
    A = node('A6', '127.0.0.5', 41694, 41794, ['ab a b map 127.0.0.1:50624=50496 lz4', 'ac a c map 127.0.0.1:50625=50496 lz4'], 1)
    B = node('B6', '127.0.0.6', 41695, 41795, ['ab b a allow 50496', 'bc b c map 127.0.0.1:50626=50496 lz4'], 1)
    time.sleep(0.5); ctl(41794, 'hint ac 127.0.0.7:41696'); ctl(41795, 'hint bc 127.0.0.7:41696'); t0 = time.time()
    d1 = wait(41794, 'ac', up, 10); d2 = wait(41795, 'bc', up, 10); d3 = wait(41794, 'ab', up, 6)
    ea = [l for l in ctl(41794, 'status').splitlines() if l.startswith('DOOR2')]; eb = [l for l in ctl(41795, 'status').splitlines() if l.startswith('DOOR2')]
    okk = d1 >= 0 and d2 >= 0 and d3 >= 0
    print(k, 'ok' if okk else 'FAIL', '%.2f %.2f %.2f' % (d1, d2, d3), '| A', ea[0].split('|')[-1].strip() if ea else '?', '| B', eb[0].split('|')[-1].strip() if eb else '?', flush=True)
    fails += 0 if okk else 1
    for p in (A, B, C): p.kill()
    for p in (A, B, C): p.wait()
    time.sleep(0.4)
print('fails', fails, 'of', N)
