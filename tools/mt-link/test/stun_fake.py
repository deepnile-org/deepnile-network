# A STUN server for the router matrix (RFC 5389's binding, enough for mt-node): it answers each binding request with
# the address it came from, as XOR-MAPPED-ADDRESS. Outside every home: 127.0.0.1.
#   python stun_fake.py [port] [host] [lie=IP:PORT]   (3478, 127.0.0.1; v9.5o: lie= answers that address to every request,
#   link-path-spec 22's PW2: a STUN that lies, outvoted by the partners' word)
import socket, struct, sys
port = int(sys.argv[1]) if len(sys.argv) > 1 else 3478
host = sys.argv[2] if len(sys.argv) > 2 else '127.0.0.1'   # v9.0: a second server elsewhere (127.0.0.2): our router's mapping per destination
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((host, port))
LIE = next((x[4:] for x in sys.argv[3:] if x.startswith('lie=')), '')   # v9.5o
MAGIC = 0x2112A442
while True:
    b, (ip, p) = s.recvfrom(2048)
    if len(b) < 20 or struct.unpack('!H', b[:2])[0] != 0x0001 or struct.unpack('!I', b[4:8])[0] != MAGIC: continue
    tid = b[8:20]
    li, lp = (LIE.rsplit(':', 1)[0], int(LIE.rsplit(':', 1)[1])) if LIE else (ip, p)   # (v9.5o: the lie, when asked for)
    a = struct.unpack('!I', socket.inet_aton(li))[0] ^ MAGIC
    attr = struct.pack('!HHBBHI', 0x0020, 8, 0, 1, lp ^ (MAGIC >> 16), a)
    s.sendto(struct.pack('!HHI', 0x0101, len(attr), MAGIC) + tid + attr, (ip, p))
