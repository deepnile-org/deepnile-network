# natbox's own check (item 13, docs\link-path-spec.md section 15): the emulated router's PCP, NAT-PMP and UPnP IGD answers,
# spoken to directly (no mt-node), so the emulation itself is known right before a node is tested against it.
#   python test_natbox_pmp.py
import os, socket, struct, subprocess, sys, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__)); RES = []
def check(name, ok, detail=''): RES.append(ok); print('%s  %s %s' % ('PASS' if ok else 'FAIL', name, detail), flush=True)
def box(home, pmp, *extra):
    p = subprocess.Popen([sys.executable, 'natbox.py', '--home', str(home), '--inside', str(47200 + home), '--map', 'apdm', '--filter', 'apdf',
                          '--pmp', pmp] + list(extra), cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    time.sleep(0.8); return p
def node(home, x=5):   # a socket standing for a node of the home: 127.H.0.x, framed through the box
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.%d.0.%d' % (home, x), 0)); s.settimeout(1.5); return s
def send(s, home, dest, payload): s.sendto(b'NB1' + bytes([64]) + socket.inet_aton(dest[0]) + struct.pack('!H', dest[1]) + payload, ('127.0.0.1', 47200 + home))
def recv(s):
    try: b, _ = s.recvfrom(65536)
    except socket.timeout: return None, None
    return (socket.inet_ntoa(b[3:7]), struct.unpack('!H', b[7:9])[0]), b[9:]
def v4m(ip): return b'\0' * 10 + b'\xff\xff' + socket.inet_aton(ip)
def pcp_map(ip, iport, sport, lease, nonce=b'N' * 12):
    return struct.pack('!BBHI', 2, 1, 0, lease) + v4m(ip) + nonce + bytes([17, 0, 0, 0]) + struct.pack('!HH', iport, sport) + v4m('0.0.0.0')
procs = []
try:
    # PCP: a mapping; anything comes in to it from outside (the router is symmetric with port-restricted filtering)
    H = 61; procs.append(box(H, 'pcp')); n = node(H); ip, ipt = n.getsockname(); GW = ('127.%d.0.254' % H, 5351)
    send(n, H, GW, pcp_map(ip, ipt, ipt, 120)); src, r = recv(n)
    ok = r is not None and src == GW and r[0] == 2 and r[1] == 0x81 and r[3] == 0 and r[24:36] == b'N' * 12
    ep = struct.unpack('!H', r[42:44])[0] if ok else 0; life = struct.unpack('!I', r[4:8])[0] if ok else 0
    check('PCP: MAP answered (result 0, the nonce back)', ok, '(external 127.0.0.%d:%d, lease %d)' % (H, ep, life))
    o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.bind(('127.0.0.1', 0)); o.sendto(b'hello-in', ('127.0.0.%d' % H, ep))
    src, r = recv(n); check('PCP: a stranger outside reaches the opened port', r == b'hello-in', '(%s)' % (r,))
    send(n, H, GW, pcp_map('127.%d.0.9' % H, ipt, ipt, 120, b'M' * 12)); src, r = recv(n)
    check('PCP: a client address that is not the sender\'s: ADDRESS_MISMATCH (12)', r is not None and r[3] == 12)
    send(n, H, GW, pcp_map(ip, ipt, ipt, 0)); src, r = recv(n); o.sendto(b'after', ('127.0.0.%d' % H, ep)); src2, r2 = recv(n)
    check('PCP: lease 0 deletes it: nothing comes in after', r is not None and r[3] == 0 and r2 is None)
    send(n, H, GW, struct.pack('!BB', 0, 0)); src, r = recv(n)
    check('PCP router asked in NAT-PMP: unsupported version (1)', r is not None and r[0] == 2 and r[3] == 1)
    # NAT-PMP: PCP answered with version 0 / unsupported version; then opcode 0 and a mapping
    H = 62; procs.append(box(H, 'natpmp')); n = node(H); ip, ipt = n.getsockname(); GW = ('127.%d.0.254' % H, 5351)
    send(n, H, GW, pcp_map(ip, ipt, ipt, 120)); src, r = recv(n)
    check('NAT-PMP router asked in PCP: version 0, unsupported version', r is not None and r[0] == 0 and struct.unpack('!H', r[2:4])[0] == 1)
    send(n, H, GW, struct.pack('!BB', 0, 0)); src, r = recv(n)
    check('NAT-PMP: the external address', r is not None and r[1] == 128 and socket.inet_ntoa(r[8:12]) == '127.0.0.%d' % H)
    send(n, H, GW, struct.pack('!BBHHHI', 0, 1, 0, ipt, ipt, 120)); src, r = recv(n)
    ok = r is not None and r[1] == 129 and struct.unpack('!H', r[2:4])[0] == 0; ep = struct.unpack('!H', r[10:12])[0] if ok else 0
    o.sendto(b'in2', ('127.0.0.%d' % H, ep)); src, r2 = recv(n)
    check('NAT-PMP: a mapping, and a stranger reaches it', ok and r2 == b'in2', '(port %d)' % ep)
    # behind another router: the external address is not public
    H = 63; procs.append(box(H, 'pcp', '--pmp-cgnat', '1')); n = node(H); ip, ipt = n.getsockname(); GW = ('127.%d.0.254' % H, 5351)
    send(n, H, GW, pcp_map(ip, ipt, ipt, 120)); src, r = recv(n)
    check('PCP behind another router: the external address given is 100.64.63.1', r is not None and socket.inet_ntoa(r[56:60]) == '100.64.63.1')
    # none: no answer, but counted
    H = 64; procs.append(box(H, 'none', '--log', os.path.join(HERE, 'natbox-pmp-64.log'))); n = node(H); ip, ipt = n.getsockname(); GW = ('127.%d.0.254' % H, 5351)
    send(n, H, GW, pcp_map(ip, ipt, ipt, 120)); src, r = recv(n)
    check('a router with none: no answer', r is None)
    # UPnP: SSDP, the description, AddPortMapping (a lease), a stranger reaches it; DeletePortMapping
    H = 65; procs.append(box(H, 'upnp')); n = node(H); ip, ipt = n.getsockname()
    send(n, H, ('239.255.255.250', 1900), b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n')
    src, r = recv(n); loc = ''
    if r: loc = [l.split(':', 1)[1].strip() for l in r.decode().split('\r\n') if l.upper().startswith('LOCATION:')][0]
    check('UPnP: SSDP answered with the description\'s place on the router', loc == 'http://127.65.0.254:49065/rootDesc.xml', '(%s)' % loc)
    import http.client
    def soap(act, args):
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                '<u:%s xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">%s</u:%s></s:Body></s:Envelope>' % (act, ''.join('<%s>%s</%s>' % (k, v, k) for k, v in args), act))
        c = http.client.HTTPConnection('127.65.0.254', 49065, timeout=3, source_address=(ip, 0))
        c.request('POST', '/ctl/IPConn', body, {'Content-Type': 'text/xml; charset="utf-8"', 'SOAPAction': '"urn:schemas-upnp-org:service:WANIPConnection:1#%s"' % act})
        rr = c.getresponse(); d = rr.read().decode(); c.close(); return rr.status, d
    c = http.client.HTTPConnection('127.65.0.254', 49065, timeout=3); c.request('GET', '/rootDesc.xml'); d = c.getresponse().read().decode(); c.close()
    check('UPnP: the description names WANIPConnection and its control URL', 'WANIPConnection:1' in d and '/ctl/IPConn' in d)
    st, d = soap('GetExternalIPAddress', [])
    check('UPnP: GetExternalIPAddress', st == 200 and '<NewExternalIPAddress>127.0.0.65</NewExternalIPAddress>' in d)
    st, d = soap('AddPortMapping', [('NewRemoteHost', ''), ('NewExternalPort', ipt), ('NewProtocol', 'UDP'), ('NewInternalPort', ipt), ('NewInternalClient', ip),
                                    ('NewEnabled', 1), ('NewPortMappingDescription', 'deepnile'), ('NewLeaseDuration', 120)])
    o.sendto(b'in3', ('127.0.0.65', ipt)); src, r2 = recv(n)
    check('UPnP: AddPortMapping with a lease, and a stranger reaches it', st == 200 and r2 == b'in3', '(%s)' % st)
    st, d = soap('AddPortMapping', [('NewRemoteHost', ''), ('NewExternalPort', ipt + 1), ('NewProtocol', 'UDP'), ('NewInternalPort', ipt), ('NewInternalClient', '127.65.0.9'),
                                    ('NewEnabled', 1), ('NewPortMappingDescription', 'x'), ('NewLeaseDuration', 120)])
    check('UPnP: mapping another client: refused (606)', st == 500 and '<errorCode>606</errorCode>' in d)
    st, d = soap('DeletePortMapping', [('NewRemoteHost', ''), ('NewExternalPort', ipt), ('NewProtocol', 'UDP')])
    o.sendto(b'after', ('127.0.0.65', ipt)); src, r2 = recv(n)
    check('UPnP: DeletePortMapping: nothing comes in after', st == 200 and r2 is None)
    H = 66; procs.append(box(H, 'upnp', '--pmp-perm-only', '1')); n = node(H); ip, ipt = n.getsockname()
    c = http.client.HTTPConnection('127.66.0.254', 49066, timeout=3, source_address=(ip, 0))
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMapping xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
            '<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient>'
            '<NewEnabled>1</NewEnabled><NewPortMappingDescription>x</NewPortMappingDescription><NewLeaseDuration>120</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>' % (ipt, ipt, ip))
    c.request('POST', '/ctl/IPConn', body, {'SOAPAction': '"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"'}); rr = c.getresponse(); d = rr.read().decode()
    check('UPnP that maps only without an end: a lease refused (725)', rr.status == 500 and '<errorCode>725</errorCode>' in d)
finally:
    for p in procs: p.kill()
    try: os.remove(os.path.join(HERE, 'natbox-pmp-64.log'))
    except OSError: pass
print('== %d of %d checks pass' % (sum(RES), len(RES)))
if RES and all(RES): print('ALL PASS')
