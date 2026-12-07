import socket, threading, time, random, os, hashlib, sys, subprocess
LOSS=float(sys.argv[1]); DELAY=float(sys.argv[2]); JIT=float(sys.argv[3]); BW=float(sys.argv[4]); N=int(sys.argv[5]); MODE=sys.argv[6] if len(sys.argv)>6 else ''
NE=subprocess.Popen(['./netem',str(LOSS),str(DELAY),str(JIT),str(BW),'0.08',MODE or 'x'])
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',50070)); srv.listen(4)
def echo():
    while True:
        c,_=srv.accept()
        def h(c):
            while True:
                d=c.recv(65536)
                if not d: break
                c.sendall(d)
            c.close()
        threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=echo,daemon=True).start()
A=subprocess.Popen(['./mt-node-linux','--udp','41101','--ctl','127.0.0.1:41799','--stun','none','--status-tcp','127.0.0.1:50061'],stdout=open('A.out','w'),stderr=subprocess.STDOUT)
B=subprocess.Popen(['./mt-node-linux','--udp','41102','--ctl','127.0.0.1:41798','--stun','none','--status-tcp','127.0.0.1:50071'],stdout=open('B.out','w'),stderr=subprocess.STDOUT)
time.sleep(0.5)
def ctl(port,line):
    s=socket.create_connection(('127.0.0.1',port)); s.sendall((line+'\n').encode()); r=s.recv(4000).decode(); s.close(); return r.strip()
print('A:',ctl(41799,'peer mac 127.0.0.1:41201 listen 127.0.0.1:50060'+(' lz4' if os.environ.get('LZ') else '')), ' B:',ctl(41798,'peer pc 127.0.0.1:41202 expose 127.0.0.1:50070'))
try:
    t0=time.time()
    while time.time()-t0<15 and 'up |' not in ctl(41799,'status').replace(': up',' up |'): time.sleep(0.2)
    if MODE=='AtoB':
        time.sleep(12); print('A sees:', ctl(41799,'status').split('\n')[2][:200]); print('B sees:', ctl(41798,'status').split('\n')[2][:200])
        raise SystemExit
    c=socket.create_connection(('127.0.0.1',50060)); c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); c.settimeout(20)
    lat=[]
    for i in range(400):
        m=os.urandom(4096); t1=time.time(); c.sendall(m); got=b''
        while len(got)<len(m): got+=c.recv(65536)
        assert got==m; lat.append(time.time()-t1)
    lat.sort(); pp=sum(lat)/len(lat)
    print(f"pingpong 4 KiB: mean {pp*1000:.1f} p50 {lat[200]*1000:.1f} p95 {lat[380]*1000:.1f} p99 {lat[396]*1000:.1f} max {lat[-1]*1000:.1f} ms")
    if os.environ.get('RPCLIKE'):
        import struct, random
        parts=[]; pos=1200
        while sum(len(x) for x in parts) < N:
            act=struct.pack('<2048f', *[random.gauss(0,1) for _ in range(2048)])
            nkv=(pos//256+1)*256; mask=b'\x00\x00'*(pos+1)+b'\x00\xfc'*(nkv-pos-1)
            parts.append(b'\x05'+struct.pack('<Q',len(act)+len(mask))+act+mask); pos+=1
        data=b''.join(parts)[:N]
    else:
        data=os.urandom(N)
    h=hashlib.sha256(data).hexdigest(); t0=time.time(); res=[]
    def rd():
        got=0; hh=hashlib.sha256()
        try:
            while got<N:
                d=c.recv(1<<20); hh.update(d); got+=len(d)
        except Exception as e: res.append('stalled at %d MB: %s'%(got>>20,e)); return
        res.append(hh.hexdigest())
    th=threading.Thread(target=rd); th.start(); c.sendall(data); th.join(120); dt=time.time()-t0
    print(f"loss={LOSS} rtt={DELAY*2000:.0f}ms bw={BW/1e6:.1f}MB/s pingpong={pp*1000:.1f} ms bulk {N>>20} MB {dt:.2f} s = {N/dt/1e6:.2f} MB/s intact={res and res[0]==h} {'' if res and res[0]==h else res}")
    c.close()
    c2=socket.create_connection(('127.0.0.1',50060)); c2.sendall(b'hello'); print('second stream:', c2.recv(10)); c2.close()
    print(ctl(41799,'status').replace('\n',' | ')[:400])
finally:
    A.kill(); B.kill(); NE.kill()
