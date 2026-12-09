# A stand-in server for test_run.py: it listens on PORT and answers "GET /health" with 200 while it is well.
#   python dummy_server.py PORT MODE [ARG]
# MODE: normal | exit S (ends after S s, code 3) | hang S (after S s it answers nothing, its port still open) |
#       ignore (does not stop when asked) | child FILE (starts a child that sleeps; writes the child's pid to FILE) |
#       print B (writes about B bytes a second of text lines to its output: the flight recorder's R1, plan 05.8) |
#       refuse7 (exits 7 at once: an mt-block member whose backends cannot wipe, decision 131's RN10) |
#       alloc MB (takes and touches MB megabytes before it listens, and keeps them: runner-spec 13's MC1 and MC2)
# A line "stop" on its port ends it (except in "ignore" or once hung).
import os, socket, subprocess, sys, time
port, mode = int(sys.argv[1]), sys.argv[2]; arg = sys.argv[3] if len(sys.argv) > 3 else ''
t0 = time.time()
if mode == 'refuse7': time.sleep(0.2); sys.exit(7)
if mode == 'alloc':   # (a MemoryError under a job's cap ends it with a traceback and code 1: the exit MC1 looks for)
    held = bytearray(int(arg) << 20); held[::4096] = b'x' * len(held[::4096])
if mode == 'child':
    c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3600)'])
    open(arg, 'w').write(str(c.pid))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', port)); s.listen(16); s.settimeout(0.2)
t_print = time.time(); k_line = 0
while True:
    if mode == 'exit' and time.time() - t0 > float(arg): sys.exit(3)
    while mode == 'print' and time.time() >= t_print:   # about B bytes a second, a tenth at a time (lines of 100 bytes; caught up after a wait)
        n = max(1, int(float(arg) / 10 / 100))
        for _ in range(n): k_line += 1; sys.stdout.write(('line %d ' % k_line).ljust(99, 'x') + '\n')
        sys.stdout.flush(); t_print += 0.1
    hung = mode == 'hang' and time.time() - t0 > float(arg)
    if hung: time.sleep(0.2); continue   # its port open, nothing answered (the kernel still takes connections)
    try: c, _ = s.accept()
    except socket.timeout: continue
    try:
        c.settimeout(2); d = c.recv(1000)
        if d.startswith(b'GET'): c.sendall(b'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok')
        elif d.strip() == b'stop' and mode != 'ignore': c.close(); sys.exit(0)
    except OSError: pass
    finally: c.close()
