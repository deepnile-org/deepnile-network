# The link's whole emulation list, one test after another (they share ports and file names), for one binary.
#   python run_list.py <binary> <out folder> [test names...]
# Each test's output goes to <out>\<name>.txt; a line per test and a summary. A test passes when it prints "ALL PASS"
# (or repeat_part6's "fails 0 of N").
import os, subprocess, sys, time
BIN = os.path.abspath(sys.argv[1]); OUT = os.path.abspath(sys.argv[2]); os.makedirs(OUT, exist_ok=True)   # (round 700: absolute: the tests run in this folder and took a relative one inside tools\)
HERE = os.path.dirname(os.path.abspath(__file__))
LIST = [
    ('mesh', ['test_mesh.py', BIN, 'fresh'], {'MTL_OLD_BIN': os.path.join(os.path.dirname(HERE), 'mt-node-v63.exe' if os.name == 'nt' else 'mt-node-v63-linux')}, 1800),
    ('part6x20', ['repeat_part6.py', BIN, '20'], {}, 3600),
    ('intro', ['test_intro.py', BIN], {}, 1800),
    ('life', ['test_life.py', BIN], {}, 1800),
    ('life4', ['test_life.py', BIN, '4'], {}, 1800),
    ('split', ['test_split.py'], {'MTL_BIN': BIN}, 1800),
    ('split-keys', ['test_split.py', '0', '-', 'keys'], {'MTL_BIN': BIN}, 1800),   # v7.1 (round 197b): the split path sealed, every order of events
    ('split-slow', ['test_split.py', '0', 'slow'], {'MTL_BIN': BIN}, 1800),
    ('relay', ['test_relay.py'], {'MTL_BIN': BIN}, 1800),
    ('rebind', ['test_rebind.py'], {'MTL_BIN': BIN}, 1800),
    ('comeback', ['test_comeback.py', BIN, '--wait', '120'], {}, 1800),
    ('pake', ['test_pake.py', BIN], {}, 900),
    ('pake-own', ['test_pake.py', BIN, '--parts', '17,18,19,20,21,22,23'], {}, 600),   # v9.8j (round 872; link-pake-spec 12.8): an own pairing's owner's step, PK17-PK23   # v9.8a (round 807; link-pake-spec 10 and 12.6): the PAKE's run on the node, PK1-PK12 behind natbox homes
    ('pair', ['test_pair.py', BIN], {}, 1800),   # v8.2 (round 241): pairing, every case of docs\link-pairing-spec.md section 10
    ('pair-pr', ['test_pair.py', BIN, '--ftype', 'port-restricted'], {}, 1800),
    ('friend3', ['test_friend3.py', BIN, '--us', 'r133-hairpin', '--runs', '2'], {}, 1800),   # round 240: two links under one key, each restarted while the other carries data
    ('relay3', ['test_relay3.py', BIN], {}, 1800),   # v8.3 (round 242): one node, two partners, both through the relay (docs\link-path-spec.md section 8c)
    ('ipv6', ['test_ipv6.py', BIN], {}, 1800),   # v8.5 (round 244): IPv6 paths inside a session (docs\link-path-spec.md section 12)
    ('ipv6flood', ['test_ipv6.py', BIN, '--flood'], {}, 900),
    ('partnerword', ['test_partnerword.py', BIN], {}, 600),
    ('memberstun', ['test_memberstun.py', BIN], {}, 900),
    ('private', ['test_private.py', BIN], {}, 900),   # v9.6l (round 384; directory-spec 10.10, O-R1's mt-node half): the offer's public: no swarm, no relay for others, the partners' WHO (PV1-PV8, PVF ten flips)
    ('openports', ['test_openports.py', BIN], {}, 600),   # v9.6n (round 386; link-spec 15, the program's N-R5): the members' doors changed on the control port with no restart (OP0-OP9, OPF ten flips)
    ('friends-reasons', ['test_friends.py', BIN, '--only', 'FGL'], {}, 1500),   # round 974 (open item B.52 (j); directory-spec 3b.10): the go-between's reasons (1), (2), (3), (5), (6) with real processes (FG6, FG7, FG8, FGE, FGY). WRITTEN, NOT RUN
    ('dirblock', ['test_dirblock.py', BIN], {}, 600),   # round 974 (open item B.45; directory-spec 5c.1; plan 03.8): the hand-over folder's half DC1f-DC6f; the model's half (DC1, DC2, DC5, DC6) only with --block and --model, SKIPPED here. WRITTEN, NOT RUN
    ('pay2-suc', ['test_pay2.py', BIN, '--only', 'suc'], {}, 1800),   # v9.8zg on (rounds 986, 986b with dn-ledger l13b, L12; tests owed 345, 361; directory-spec 3b.2): two homes SUCCEED one old owner key, the winner's word, a third device yields, SUC-I1 to SUC-I6. WRITTEN, NOT RUN
    ('pay2-succeed2', ['test_pay2.py', BIN, '--only', 'succeed2'], {}, 1800),   # (rounds L12-LQ3, L13 LR5; tests owed 350, 359; economy-protocol-spec 22.3, 23.3): refusal 5 at the intake, two intakes of one ledger, the node's yield. WRITTEN, NOT RUN
    ('pay2-kinds', ['test_pay2.py', BIN, '--only', 'kinds,ties'], {}, 3600),   # (round 986, L13 LR1-LR3, L13F; tests owed 346, 355-357, 368; directory-spec 3b.13e (C), economy-protocol-spec 23): KEYTIE, the asker's counts of kinds 2 and 4, the pool's pay through a relay and a head. WRITTEN, NOT RUN
    ('pay2-pages', ['test_pay2.py', BIN, '--only', 'pages'], {}, 1500),   # (round 986b; tests owed 362; directory-spec 3b.13c): the denied list's pages carried, WK-I37 to WK-I40. WRITTEN, NOT RUN
    ('pay', ['test_pay.py', BIN, '--ledger-exe', os.path.join(HERE, '..', '..', 'ledger', 'out', 'dn-ledger-l3.exe')], {}, 900),   # v9.8s (round 960 / L3; economy-protocol-spec 15): the node's path to the ledger, PY1-PY12; only where tools/ledger exists
    ('frinvite', ['test_frinvite.py', BIN], {}, 900),   # v9.8r (round 959; directory-spec 3b.12): the keyed friend invite, FI1-FI13 (FI14 `lan` and FI15 `hard` by their words: natbox homes)
    ('recnew', ['test_recnew_node.py', BIN], {}, 900),   # v9.8o (round 957; directory-spec 3b.11): new recovery words on every computer, RC1-RC11
    ('frcarry', ['test_frcarry.py', BIN], {}, 900),   # v9.8n (round 956; directory-spec 3b.10): a friendship carried, FC1-FC13
    ('owndev', ['test_owndev.py', BIN], {}, 900),   # v9.8m (round 955; directory-spec 3b.9): the owner's computers' records and meetings, OD1-OD14
    ('friends', ['test_friends.py', BIN], {}, 2400),   # (round 700: 2,400 s: round 650's was stopped 7 s into FG5 at 1,500)   # v9.6m (round 385; directory-spec 10.11, B.52 (a)): the friends' path: a trusted device's card in a head's view (FD1-FD7, FDF ten passes)
    ('startrules', ['test_startrules.py', BIN, '--old', os.path.join(os.path.dirname(HERE), 'out', 'mt-node-v96k.exe')], {}, 900),   # v9.6l (round 384; link-spec 13, 14, update-trust-spec 3d): exit 4, --dir, MTL_TEST's commands, the switches removed, the release keys   # v9.6k (link-path-spec 22b; N-R2, decision 207): our address from the members, the public server a fallback (MS1-MS7)
    ('paths', ['test_paths.py', BIN], {}, 600),   # v9.6g (round 370; link-spec 10, G.35): paths on Windows in UTF-8 (PA1-PA7; tests owed T123, round 432)
    ('invite', ['test_invite.py', BIN], {}, 600),   # v9.6s (round 431; directory-spec 10.8 (2), DIR-I69, G.27 (x)): an invitation's hints to the cores at once (IV1, IV2, IVF ten passes)
    ('filesig', ['test_filesig.py', BIN], {}, 300),   # v9.6r (round 430; directory-spec 10.10's FS-I1, B.52 (d)): a file the directory reads again is changed when its bytes are (FS1, FS2)
    ('keepport', ['test_keepport.py', BIN], {}, 600),   # v9.5o (link-path-spec 23, PORT-I1; the audit's finding 23): an open device keeps its first port between runs   # v9.5o (link-path-spec 22, PW-I1; the audit's finding 8): our public address from the partners' word, STUN one voice   # v9.5o (link-path-spec 18a, V6-I7; the audit's finding 14): a live pair's stand-in kept through a flood of new MTL3 senders
    ('home', ['test_matrix.py', BIN, '--cells', 'same:port-restricted-nh,same:r133-hairpin-nolan'], {}, 1800),   # v8.6 (round 246): the home addresses before the handshake; who sends first (no relay)
    ('bcast', ['test_bcast.py', BIN], {}, 1800),   # round 248b: the home network's broadcast still reaches the partner (240/4 swallowed it in v8.5-v8.6c)
    ('stall', ['test_v65.py', BIN, '--parts', '4'], {}, 900),
    ('k4recv', ['test_v65.py', BIN, '--parts', '8'], {}, 900),   # v9.5o (link-spec 9, K4b; the audit's finding 3): the receive side's window against a sender that ignores it   # B.14 (round 263): a node whose own loop stopped 10 s blames no partner (v6.5's K9)
    ('halfclose', ['test_halfclose.py', BIN], {}, 1800),   # v8.7 (round 252): half-close (docs\link-path-spec.md section 13)
    ('natbox-pmp', ['test_natbox_pmp.py'], {}, 300),   # v8.9 (round 271): the emulated router's own port-mapping answers
    ('portmap', ['test_portmap.py', BIN], {}, 1200),   # v8.9 (round 271): the router opens a port, with the owner's yes (docs\link-path-spec.md section 15)
    ('birthday', ['test_birthday.py', BIN], {}, 1800),   # v9.0 (round 276): the birthday search for hard routers (docs\link-path-spec.md section 16)
    ('crossing', ['test_crossing.py', BIN], {}, 1200),   # v9.0 (round 276): two first messages that cross (open item B.30, link-security-spec 9b)
    ('freshdoor', ['test_freshdoor.py', BIN], {}, 1800),   # v9.1 (round 279): the fresh door for a router with round 133's quirk (docs\link-path-spec.md section 17)
    ('relayoffer', ['test_relayoffer.py', BIN], {}, 1800),   # v9.2: the relay on members: the owner's offer, measured reachable, the ceiling (docs\link-path-spec.md section 8d)
    ('relaydoor', ['test_relaydoor.py', BIN], {}, 1200),
    ('minver', ['test_minver.py', BIN], {}, 900),   # v9.3f: the minimum-version statement on the link (link-security-spec 9c)   # v9.3e: the relay's front door (link-path-spec 8d, open item B.33)
    ('dial', ['test_dial.py', BIN], {}, 1200),
    ('meter', ['test_meter.py', BIN], {}, 1500),   # v9.3l (plan 02's 02.9): the month's meter, the ceiling, the uplink (link-path-spec 20)
    ('keystore', ['test_keystore.py', BIN], {}, 300),   # v9.3l (plan 02's 02.10 SE2): the key at rest by DPAPI (link-security-spec 9d)
    ('bcast-echo', ['test_bcast.py', BIN, '--echo'], {}, 900),   # v9.3l (02.10 SE1): our own broadcast come back: own_echo, never a security counter (8b)
    ('strangers', ['test_strangers.py', BIN, '--old', os.path.join(os.path.dirname(HERE), 'out', 'mt-node-v93j.exe')], {}, 1200),   # v9.3k: strangers through the member's relays (link-path-spec 19a, open item B.40)   # v9.3j (plan 02's 02.15): dial by card, the open member, short contacts, hints, expected keys, the sealed datagram (link-path-spec 19)
    ('forgedj', ['test_forgedj.py', BIN], {}, 600),   # v9.3m (open item B.41, link-path-spec 19): a stranger's first message needs mac2; a forged source gets one cookie reply a second, nothing more
    ('devicekey', ['test_devicekey.py', BIN], {}, 300),   # v9.3m (plan 06.4's HK6, link-security-spec 9d): --device-key and --show-keys
    ('ipv6first', ['test_ipv6first.py', BIN], {}, 1800),
    ('meet6', ['test_meet6.py', BIN, '--out', OUT], {}, 3600),   # round 977 (directory-spec 5.1e): the meeting points on the IPv6 DHT, --dir-meet6: MP6-1 to MP6-10 as written, RG6-1 (NOT READY, exit 3, on a binary without the option)
    ('scenarios', ['test_scenarios.py', BIN], {}, 3600),
    ('region', ['test_region.py', BIN], {}, 900),   # v9.5n (directory-spec 5.1b, owed by plan 04.6): the region step, `dir region next|status|drop`, RG1-RG4 (skipped before v9.5n)
    ('heads', ['test_heads.py', BIN], {}, 900),   # v9.5p (update-trust-spec 4d; the audit's finding 4): the release log's heads: --check-head on the release tool's own files, two nodes' heads-heard.txt (skipped before v9.5p)
    ('beacon', ['test_beacon.py', BIN, '--out', OUT], {}, 1800),   # v9.7k (round 540; link-spec 17.2, HS-O3's HS3.1n): the beacon keeper, BK1-BK10 (BK9 a day at k 200: 432 s)
    ('unsend', ['test_unsend.py', BIN, '--out', OUT], {}, 900),   # v9.7l (round 541; link-spec 17.1, HS-O3's HS3.3n): `unsend`, DR1-DR11
    ('advice', ['test_advice.py', BIN], {}, 300),   # v9.5l (plan 05's 05.7, directory-spec 12b): the adviser's one-shot on synthetic folders (skipped before v9.5l)   # v9.5k (plan 02's 02.12, docs\link-emulation-spec.md): the many-node emulation (netsim.py, scenario.py): SC1 200 nodes, SC2 M2's numbers ten times, SC3 L-11, L-26, L-30; SC4 --router-kind (skipped before v9.5k)   # v9.4a (plan 02's 02.6, link-path-spec 18a): the first contact over IPv6 (BEP 32's DHT); F6-1 and F6-5 ten times apart: --runs 10 --only F6-1,F6-5
    ('sealed-only', ['test_sealed_only.py', BIN], {}, 2400),   # v9.8zj (round 993; link-security-spec 9g; tests owed 374): --sealed-only, SO1-SO6 (SO6 runs test_v7.py and test_relay3.py again with the option: about 12 minutes)
    ('dirtwo', ['test_dirtwo.py', BIN], {}, 2400),   # v9.8zh (round 986c; directory-spec 5c.23; tests owed 366): --dir-two-halves, DT1-DT5 (the real 60 s and 120 s; the hour by MTD_TEST_CLOCK_OFFSET_S: about 8 minutes)
    ('dirtwo-big', ['test_dirtwo.py', BIN, 'DT6', 'DT7', '--big'], {}, 1200),   # v9.8zh (5c.23 (6), DIR-I159): MPONG's busy byte past 24 contacts, an older head (v9.8zg) at the cap; 31 nodes (SKIP below 3 GB free)
    ('suspend', ['test_suspend_linux.py', BIN], {}, 300),   # v9.8zf (round 986; directory-spec 5a, DIR-I157; tests owed 344): Windows SW1-SW2, Linux SL1-SL6 (row 344's WSL run: run_suspend_wsl.sh)
    ('relayfirst', ['test_relayfirst.py', BIN], {}, 1800),   # v9.8zl (round 1002; link-spec 19, LK-I4-LK-I8): RF0-RF7 on r1002-relayfirst.jsonl, ten runs (a timing test), its "old" nodes on v9.8zk
    ('obscap', ['test_obscap.py', BIN], {}, 600),   # v9.8zl (round 1002; directory-spec 5c.23, DIR-I162): OC1-OC4, the observers' test switch and its gate
    ('mpcap', ['test_mpcap.py', BIN], {}, 600),   # v9.8zm (round 1004; directory-spec 5c.23, DIR-I163): MC1-MC4, the measuring contacts' test switch and its gate
]
want = set(sys.argv[3:])
# (round 709) the tests that take --out make their folders under this list's folder, never under tools\: the folder itself to those
# that make NAME-HHMMSS inside it, a NAME-HHMMSS folder of their own to those that use the folder given as theirs. The others take no
# --out and still write here (named in the open items).
OUT_PARENT = {'pay2-suc', 'pay2-succeed2', 'pay2-kinds', 'pay2-pages', 'pake', 'pake-own', 'private', 'openports', 'friends', 'owndev', 'frcarry', 'recnew', 'frinvite', 'pay', 'startrules', 'invite', 'filesig', 'birthday', 'freshdoor', 'relayoffer', 'minver', 'meter', 'ipv6first', 'advice'}
OUT_SELF = {'paths', 'scenarios', 'memberstun'}
# (17 Nov) an entry may need a newer node than BIN: (name -> the lowest version), read from BIN's selftest ("mt-node v9.1")
NEEDS = {'pay2-suc': (9, 8, 'z'), 'pay2-succeed2': (9, 8, 'z'), 'pay2-kinds': (9, 8, 'z'), 'pay2-pages': (9, 8, 'z'), 'pay': (9, 8, 's'), 'frinvite': (9, 8, 'r'), 'recnew': (9, 8, 'q'), 'frcarry': (9, 8, 'p'), 'owndev': (9, 8, 'm'), 'pake': (9, 8, 'a'), 'pake-own': (9, 8, 'j'), 'beacon': (9, 7, 'k'), 'unsend': (9, 7, 'l'), 'relayoffer': (9, 2, ''), 'relaydoor': (9, 3, 'e'), 'minver': (9, 3, 'f'), 'dial': (9, 3, 'j'), 'strangers': (9, 3, 'k'), 'meter': (9, 3, 'l'), 'keystore': (9, 3, 'l'), 'bcast-echo': (9, 3, 'l'), 'forgedj': (9, 3, 'm'), 'devicekey': (9, 3, 'm'), 'ipv6first': (9, 4, ''), 'region': (9, 5, 'n'), 'k4recv': (9, 5, 'o'), 'ipv6flood': (9, 5, 'o'), 'partnerword': (9, 5, 'o'), 'keepport': (9, 5, 'o'), 'heads': (9, 5, 'p'), 'memberstun': (9, 6, 'k'), 'private': (9, 6, 'l'), 'startrules': (9, 6, 'l'), 'friends': (9, 6, 'm'), 'openports': (9, 6, 'n'), 'paths': (9, 6, 'g'), 'filesig': (9, 6, 'r'), 'invite': (9, 6, 's')}   # (17 Nov, round 303) the letter too
OUT_PARENT |= {'sealed-only', 'dirtwo', 'dirtwo-big', 'suspend'}   # (plan 12 step 6, the node lane: each makes NAME-HHMMSS inside the list's folder)
OUT_PARENT |= {'friends-reasons', 'dirblock'}   # (round 1001: round 997's night found their folders beside the tests: both take --out)
NEEDS.update({'sealed-only': (9, 8, 'zj'), 'dirtwo': (9, 8, 'zh'), 'dirtwo-big': (9, 8, 'zm'), 'suspend': (9, 8, 'zf')})   # (plan 12 step 6: two letters, read whole by BIN_V below)
OUT_PARENT |= {'relayfirst', 'obscap'}; NEEDS.update({'relayfirst': (9, 8, 'zl'), 'obscap': (9, 8, 'zl')})   # (round 1002: both take --out)
OUT_PARENT |= {'mpcap'}; NEEDS.update({'mpcap': (9, 8, 'zm')})   # (round 1004: it takes --out)
import re
try: _st = subprocess.run([BIN, '--selftest'], capture_output=True, text=True, timeout=60).stdout
except Exception: _st = ''
_m = re.search(r'mt-node v(\d+)\.(\d+)([a-z]*)', _st); BIN_V = (int(_m.group(1)), int(_m.group(2)), _m.group(3)) if _m else None
res = []
for name, args, env, tmo in LIST:
    if want and name not in want: continue
    if name in NEEDS and BIN_V is not None and BIN_V < NEEDS[name]:
        line = '%-11s SKIP  (needs mt-node v%d.%d%s, this is v%d.%d%s)' % ((name,) + NEEDS[name] + BIN_V)
        print(line, flush=True); open(os.path.join(OUT, 'list.log'), 'a', encoding='utf-8').write(line + '\n'); continue
    e = dict(os.environ); e.update(env); e['LINKTEST_OUT'] = OUT   # (round 716) the 22 tests that make NAME-HHMMSS beside themselves make it here
    if name in OUT_PARENT: args = args + ['--out', OUT]
    elif name in OUT_SELF: args = args + ['--out', os.path.join(OUT, name + '-' + time.strftime('%H%M%S'))]
    t0 = time.time(); out = os.path.join(OUT, name + '.txt')
    with open(out, 'w') as fo:   # (round 700: a test past its cap stopped with its whole tree: round 650's friends left its nodes running about 8 h)
        p = subprocess.Popen([sys.executable, '-u'] + args, cwd=HERE, env=e, stdout=fo, stderr=subprocess.STDOUT, **({} if os.name == 'nt' else {'start_new_session': True}))
        try: rc = p.wait(timeout=tmo)
        except subprocess.TimeoutExpired:
            rc = 'timeout'
            if os.name == 'nt': subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)], capture_output=True)
            else:
                try: os.killpg(p.pid, 9)
                except Exception: pass
            try: p.wait(timeout=30)
            except Exception: pass
    s = open(out, encoding='utf-8', errors='replace').read()
    ok = rc == 0 and (re.search(r'(?m)^ALL PASS\b', s) is not None or (name.startswith('part6') and re.search(r'(?m)^fails 0 of ', s) is not None))   # round 1001: the exit code and a line of its own; the words anywhere in a line (sealed-only's SO6 quoting an inner run's "ALL PASS") made PASS of a part whose checks failed
    fails = [l.strip() for l in s.splitlines() if 'FAIL' in l][:3]
    line = '%-11s %s  %4.0f s  exit %s  %s' % (name, 'PASS' if ok else 'FAIL', time.time() - t0, rc, ' | '.join(fails)[:200])
    print(line, flush=True); res.append((name, ok))
    open(os.path.join(OUT, 'list.log'), 'a', encoding='utf-8').write(line + '\n')
print('== %d of %d pass: %s' % (sum(1 for r in res if r[1]), len(res), ', '.join(r[0] for r in res if not r[1]) or 'none failed'), flush=True)
