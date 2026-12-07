# two partners on one node's single port, at the same time; then a partner restarts, then the node itself restarts
import socket, threading, time, os, hashlib, subprocess
def echo_srv(port):
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); srv.bind(('127.0.0.1',port)); srv.listen(8)
    def run():
        while True:
            c,_=srv.accept()
            def h(c):
                while True:
                    d=c.recv(65536)
                    if not d: break
                    c.sendall(d)
                c.close()
            threading.Thread(target=h,args=(c,),daemon=True).start()
    threading.Thread(target=run,daemon=True).start()
echo_srv(50070); echo_srv(50090)
def node(name,udp,ctl):
    return subprocess.Popen(['./mt-node-linux','--udp',str(udp),'--ctl',f'127.0.0.1:{ctl}','--stun','none'],stdout=open(name+'.out','a'),stderr=subprocess.STDOUT)
def ctl(port,line):
    for i in range(50):
        try:
            s=socket.create_connection(('127.0.0.1',port)); s.sendall((line+'\n').encode()); r=s.recv(8000).decode(); s.close(); return r.strip()
        except OSError: time.sleep(0.1)
for f in ('A.out','B.out','C.out'):
    open(f,'w').close()
A=node('A',41101,41799); B=node('B',41102,41798); C=node('C',41103,41797)
def setupA(): print('A:', ctl(41799,'peer b 127.0.0.1:41102 listen 127.0.0.1:50060'), ctl(41799,'peer c 127.0.0.1:41103 listen 127.0.0.1:50080'))
def setupB(): print('B:', ctl(41798,'peer a 127.0.0.1:41101 expose 127.0.0.1:50070'))
def setupC(): print('C:', ctl(41797,'peer a 127.0.0.1:41101 expose 127.0.0.1:50090'))
setupA(); setupB(); setupC()
def wait_up(port, n, t=10):
    t0=time.time()
    while time.time()-t0<t:
        st=ctl(port,'status')
        if st.count(': up |')>=n: return time.time()-t0
        time.sleep(0.1)
    return -1
print('both up after', wait_up(41799,2))
def bulk(port,N,res,key):
    try:
        c=socket.create_connection(('127.0.0.1',port)); c.settimeout(30)
        data=os.urandom(N); h=hashlib.sha256(data).hexdigest(); out=[]
        def rd():
            got=0; hh=hashlib.sha256()
            while got<N:
                d=c.recv(1<<20)
                if not d: break
                hh.update(d); got+=len(d)
            out.append(hh.hexdigest())
        th=threading.Thread(target=rd); th.start(); t0=time.time(); c.sendall(data); th.join(60); dt=time.time()-t0
        res[key]=f"{N/dt/1e6:.1f} MB/s intact={bool(out) and out[0]==h}"; c.close()
    except Exception as e: res[key]='error '+str(e)
res={}
ts=[threading.Thread(target=bulk,args=(50060,30<<20,res,'b')),threading.Thread(target=bulk,args=(50080,30<<20,res,'c'))]
[t.start() for t in ts]; [t.join() for t in ts]
print('two at once:', res)
# B restarts on the same port (its state is gone): A must notice, reset, and carry a new connection
B.kill(); B.wait(); time.sleep(1); B=node('B',41102,41798); setupB()
print('b up again after', wait_up(41799,2,15))
res={}; bulk(50060,5<<20,res,'b'); print('after B restarted:', res)
# A restarts (new session numbers): B and C must notice and follow
A.kill(); A.wait(); time.sleep(1); A=node('A',41101,41799); setupA()
print('both up again after', wait_up(41799,2,15))
res={}; bulk(50060,5<<20,res,'b'); bulk(50080,5<<20,res,'c'); print('after A restarted:', res)
print(ctl(41799,'status').replace('\n',' | ')[:900])
for p in (A,B,C): p.kill()
