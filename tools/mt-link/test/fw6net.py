# fw6net: IPv6 as the emulation sees it (docs\link-path-spec.md section 12). Every node's IPv6 socket (mt-node with
# MTL_FW6=127.0.0.1:PORT and MTL_TEST_V6=its global address) sends here, over IPv4:
#   "NB6" | src IPv6 (16) | src port (2) | dst IPv6 (16) | dst port (2) | packet
# and this network delivers "NB6" | src IPv6 | src port | packet to the destination node, when the destination's home
# firewall lets it in. No address translation: the address is the device's own.
#   --fw PREFIX=POLICY,...  apdf: in only from an address and port the inside sent to within --life (the usual stateful
#                           firewall); eif: anything in; closed: nothing in. A prefix like fd00:61::/32. Default apdf.
#   --npt INSIDE=OUTSIDE,...  (v9.4, link-path-spec 18b) a home that translates its prefix (NPTv6), e.g.
#                           fd00:61::/48=fd00:91::/48: a frame from INSIDE leaves with OUTSIDE's prefix, a frame to OUTSIDE
#                           goes to INSIDE (the firewall's policy is the inside prefix's), and a frame from outside to an
#                           INSIDE address is not routed (npt_inside). Without it nothing changes.
#   python fw6net.py --port 47300 --fw fd00:61::/32=apdf,fd00:62::/32=apdf --life 120 --log fw6.log
import argparse, ipaddress, socket, time

ap = argparse.ArgumentParser()
ap.add_argument('--port', type=int, required=True)
ap.add_argument('--fw', default='')
ap.add_argument('--life', type=float, default=120)
ap.add_argument('--log', default='')
ap.add_argument('--npt', default='')
A = ap.parse_args()
NPT = []   # (v9.4) (inside, outside) networks of one length
for item in [x for x in A.npt.split(',') if x]:
    i_, o_ = item.split('='); NPT.append((ipaddress.IPv6Network(i_), ipaddress.IPv6Network(o_)))
    assert NPT[-1][0].prefixlen == NPT[-1][1].prefixlen, item
def _swap(ip16, a, b):
    x = int.from_bytes(ip16, 'big'); low = (1 << (128 - a.prefixlen)) - 1; return (int(b.network_address) | (x & low)).to_bytes(16, 'big')
def npt_out(ip16):   # the source as the outside sees it
    ad = ipaddress.IPv6Address(ip16)
    for i_, o_ in NPT:
        if ad in i_: return _swap(ip16, i_, o_)
    return ip16
def npt_in(ip16):    # the destination as the inside has it
    ad = ipaddress.IPv6Address(ip16)
    for i_, o_ in NPT:
        if ad in o_: return _swap(ip16, o_, i_)
    return ip16
def npt_hidden(dst16, src16):   # an inside address asked from outside its home: not routed
    dd, ss = ipaddress.IPv6Address(dst16), ipaddress.IPv6Address(src16)
    return any(dd in i_ and ss not in i_ for i_, o_ in NPT)
FW = []
for item in [x for x in A.fw.split(',') if x]:
    pre, pol = item.split('=')
    assert pol in ('apdf', 'eif', 'closed'), pol
    FW.append((ipaddress.IPv6Network(pre), pol))
def policy(ip16):
    a = ipaddress.IPv6Address(ip16)
    for net, pol in FW:
        if a in net: return pol
    return 'apdf'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', A.port)); s.settimeout(0.5)
where = {}   # (ip16, port2) -> the node's IPv4 address (learned from what it sends)
sent = {}    # (inside endpoint, remote endpoint) -> the time the inside last sent to it
C = dict(out=0, delivered=0, filtered=0, closed=0, nowhere=0, bad=0, npt_inside=0)
t_log = 0
while True:
    try: b, inner = s.recvfrom(70000)
    except socket.timeout: b = None
    except OSError: b = None
    tn = time.time()
    if b is not None:
        if len(b) < 39 or b[:3] != b'NB6': C['bad'] += 1
        else:
            src = (b[3:19], b[19:21]); dst_w = (b[21:37], b[37:39]); payload = b[39:]
            where[src] = inner; sent[(src, dst_w)] = tn; C['out'] += 1   # (the inside's own address; the destination as it wrote it)
            src_o = (npt_out(src[0]), src[1]); dst = (npt_in(dst_w[0]), dst_w[1])   # (v9.4: without --npt both are as given)
            if npt_hidden(dst_w[0], src[0]): C['npt_inside'] += 1
            elif dst not in where: C['nowhere'] += 1
            else:
                pol = policy(dst[0])
                if pol == 'closed': C['closed'] += 1
                elif pol == 'apdf' and tn - sent.get((dst, src_o), -1e9) > A.life: C['filtered'] += 1
                else: s.sendto(b'NB6' + src_o[0] + src_o[1] + payload, where[dst]); C['delivered'] += 1
    if A.log and tn - t_log > 5:
        t_log = tn
        with open(A.log, 'a') as f: f.write('%.1f %s\n' % (tn, ' '.join('%s=%d' % kv for kv in C.items())))
