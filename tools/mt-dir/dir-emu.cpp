// dir-emu: the directory's emulator (docs\directory-spec.md 11; plan 03's round 03.4). Hundreds or thousands of
// sans-IO directory nodes (dir-proto.h) in one process, one virtual clock, a virtual network and a fake DHT. Nothing
// here reads the real clock (but the wall time it reports) or a socket: one seed gives one run, and the trace's
// BLAKE2b says so (case DE0).
//
//   dir-emu.exe --case ID|all [--seed N] [--nodes N] [--heads N] [--minutes M] [--loss P] [--delay-ms LO-HI[,LO-HI]]
//               [--classes O,C,S] [--regions R] [--hostile KIND:SHARE] [--partition G:T0:T1] [--asn N]
//               [--dht-nodes M] [--dht-hostile KIND:SHARE] [--keep-s S] [--n-dir N] [--trials N] [--json OUT]
//               [--max-inflight N] [--max-cards N] [--dht-paths N] [--no-density]
//               [--tick-ms MS] [--slow SHARE] [--period-ms MS] [--probe-timeout-ms MS] [--suspicion-max-s S] [--fanout N]
//               [--passive N] [--shuffle-s S] [--selfcheck-s S] [--spread lazy|plumtree] [--batch-ms MS] [--graft-ms MS] [--sync-s S]
//               [--own-ask-s S] [--crash-log OUT] [--probe-tries N] [--dead-floor-s S] [--short-one-s S] [--answer-cap-s S] [--ping-gap G] [--void-k K] [--retry-keep-s S] [--susp-try-s S] [--stry-gap-s S] [--stry-at-dead 0|1] [--lone-extra 0|1] [--bye-heard 0|1] [--top-alive 0|1] [--unheard 0|1] [--sw-trace OUT]
//   cases: DE0 D-01 D-02 D-03 D-04 D-05 D-06 D-07 D-07n P44 I2 I3 I3b I3f I5 WH1 SW1 SW2 SW4 SW5 SW6 SW7 SP1 SP2 SP3 SP3c SP4 SP5 SP6
//          HV1 HV2 HV3 HV4 HV5 TW1 AV1 AV2 AV3 AV3b AV4 RL1
//   v50f (round 974; directory-spec 13.8 and 11.2; open item B.46 (b)): [--quiet-share P] (a percent, 0 to 100; 0, the default:
//   off). A device is quiet when u(hmix(seed, device, 0x51E7)) * 100 < P: a hash of the run's seed and the device's index, never
//   a draw of the run's stream, so the stream is the same at every P and a device quiet at 10 is quiet at 30. On a quiet device
//   every node that is not hostile, the member nodes and any observer node added after one, is configured as mt-node's
//   --dir-quiet does it: swarm::quiet_conf, view::quiet_conf, its door not reachable (5.1's announce rule), no relay offer
//   (DQ-I4). Only then the case line gains "quiet" (the counts, the quiet devices' own bytes beside the full members', the
//   quiet nodes' announces, refused OBSERVEs and widest active view, the crashes) and D-03 its split of the head-trials by the
//   leaving member's kind (quiet.case). No case's rule changed: a case run with a share reports, its pass word is its own
//   rule's over all members. NOT MEASURED: nothing was run with a share; nothing bounds the share
//   v34 (round 539, the mt-node lane's second helper, 28 Nov; found by round 535's OB1): the headers mt-node v9.7j's (mt-view.h's
//   Observer keeps a source's renewal time: one OBSERVE a minute, not one a tick past 60 s, 5c.13)
//   v33 (round 537, the mt-node lane's second helper, 28 Nov; open item G.27 (bo)): the headers mt-node v9.7h's (mt-swarm.h's pig: a
//   SUSPECT or DEAD of a subject held ALIVE above it is not piggybacked, 5a.19)
//   v32 (round 535, the mt-node lane's second helper, 28 Nov; G.33 (h)'s rest): OB1 mended (directory-spec 5c.12's tests): a head's
//   source counted once it answered a TOP; tops_sent, tops_at_observe, beats_sent, members_top_Bps; the rule by the two worlds
//   v31 (round 528, the mt-node lane's helper, 28 Nov; open item G.34 (l), decision 248 (k)): the headers mt-node v9.7b's (mt-swarm.h's
//   defaults, directory-spec 5a.18: ping_gap 0 and dead_floor_s 1.5, round 525's candidate); `--ping-gap 1 --dead-floor-s 2.5` v30's probe
//   v30 (round 526, the mt-node lane's helper, 28 Nov; open item G.33 (h), decision 248 (j)): the headers mt-node v9.7a's (mt-view.h,
//   directory-spec 5c.12: a slot refused by three in a row waits 60 s x 2^k, a refusal says the seconds to room); --pace 0 (the old
//   rule, a measure); NEW OB1 (one swarm of 60, 150 heads: the capacity exceeded). V (5c.10) is mt-node's, not modelled here
//   v29 (round 523, the mt-node lane's helper, 28 Nov; open items G.27 (bb), G.22 (f)): the headers mt-node v9.6z's (mt-spread.h: a
//   TWICE announced before its key's card remembered 120 s and pulled once the key is known, directory-spec 3a.4, DIR-I75; a speaker's
//   heads kept apart from its evidence, 5b, DIR-I76: the emulator makes no head, so only the first can change a trace); TW1's
//   measures gain twice_late (the honest members' TWICEs so pulled)
//   v28 (round 521, the mt-node lane's helper, 28 Nov; open items B.56 (d) and G.25 (f)): built with the headers as they stand
//   (mt-node v9.6x's: round 438's order key, mt-view.h's order_key and dir-proto.h's step_of; no step time is set here, so every
//   key's step is the 10 ms default and the order is v27's: directory-spec 10.14); D-05 takes --hostile as D-04 does (a share of
//   the swarm's members; the case's two lying sources as before); without --hostile its draws are v27's
//   v27 (round 372's helper, 25 Nov): the protocol's (mt-dir headers: mt-node v9.6h's, its own round) in directory-spec 5a.17 (a late
//   ACK teaches its target's answer time; an ACK to any PING of a probe answers it; the probe's last PING waits for that time, 3 s at
//   most: decision 213); --answer-cap-s S and --ping-gap G (open item 34 (l), measured only); `swim` gains ans_taught, ans_late and
//   ans_forgot; every line gains `frame_bytes` (what the honest members' devices sent, by frame, by the events inside, handshakes,
//   KEEPs and raw datagrams: emulator-only, read only). No case's rule or random draw changed
//   v26 (round 369's helper, 24 Nov): the protocol's (mt-dir headers: mt-node v9.6g's, its own round) in directory-spec 5a.16 (the
//   others void an accuser only on its subject's flag in its refuting ALIVE, X's own 5a.8 cut; two refutations void nobody; a probe of
//   three PINGs; DEAD at once never sooner than the floor after the first counted accusation; only a higher incarnation beats a
//   SUSPECT: decision 211); --probe-tries and --dead-floor-s; every line gains `swim` (the honest members' flags taken, cuts said by a
//   raise, DEADs held by the floor, same-incarnation ALIVEs kept SUSPECT: read only); SW1 and SW2 count the slow members' false-DEAD
//   episodes apart; fmt sized to its text (v25's 2,048-byte buffer cut v26's longer line). No case's rule or random draw changed
//   v25 (round 366's helper, 24 Nov): NEW case SP3c (directory-spec 11.3): SP3's 5% loss, 10 heads, 30 crashes from the 20th minute;
//   each crash's time until DEAD at every online member, ticket holder and head that ranked it, and the cuts of 5a's others' rule
//   (DIR-I32) held at its crash, read from each node's Swarm by a named test read (mt-swarm.h unchanged); --crash-log OUT, a line a
//   crash. The headers are v24's (mt-node v9.6d); no other case's code, rule or random draw changed
//   v24 (round 361's helper, 24 Nov): the protocol's (mt-dir headers: mt-node v9.6d) in directory-spec 5a.15 (2b) (a record seen
//   30 s or more before, sent again, answered with the ALIVE that beats it: decision 209, G.27 (bi)); `records` gains `beaten_seen`
//   (the honest members' answers to such records, a part of `beaten`, read only)
//   v23 (round 359's helper, 24 Nov): the protocol's (mt-dir headers: mt-node v9.6c) in directory-spec 5a.15 (2a) (a record of a
//   lower incarnation answered only with an ALIVE signed after its mark on the subject's own clock: decision 204, G.27 (bg)); every
//   case's line gains `records` (the honest members' old_life, beaten and unbeaten counts, read only)
//   v22 (round 358's helper, 23 Nov): the protocol's (mt-dir headers: mt-node v9.6c) in directory-spec 5a.13 (a card carried in a
//   FORWARDJOIN is that neighbour's from us: SW4), 5a.14 (a record older than a held card is about an earlier life: D-06) and 5a.15
//   (a record beaten by an ALIVE held is answered with that ALIVE: SW2); TW1's TWICE demanded at every honest online member that took a card of the key
//   (m6), the others reported; D-06's and P44's truth's TOP without the 5 s grace, a member demanded once it stood 5 s and its card
//   is out 5 s (decision 202 (2), (3); directory-spec 3a.8 and 11.3)
//   v21 (round 351's helper, 20 Nov): the protocol's (mt-dir headers: mt-node v9.6a) in directory-spec 3a.5 (S-04 restated: a
//   newer card that adds field 11 or 17 the held one lacked is taken inside the 10 s; the stand-in cards name both: no world meant
//   to move); 5c.10's relayed network is mt-node's net_of (this emulator's already gives each device its own network)
//   v20 (round 347's helper, 20 Nov): the protocol's (mt-dir headers: mt-node v9.5z) in directory-spec 5c.9 (a held and wanted
//   block's head view from its member core; no case here holds and wants one block on one node: no world meant to move)
//   v19 (round 343's helper, 20 Nov): the protocol's (mt-dir headers: mt-node v9.5y) in directory-spec 5a.12 and 10.8 (3) (a quiet
//   neighbour asked for our own card, dropped after three asks unanswered; our own key's GOSSIP or IHAVE not relaying; a member alone
//   that JOINed each of its contacts once searches); every case's line gains `drops` (the honest members' drops as silent and by the
//   asks, of honest and of hostile neighbours: read at the end, nothing changed); --own-ask-s (0: the asks off, a diagnosis switch)
//   v18 (round 341's helper, 20 Nov): the protocol's (mt-dir headers: mt-node v9.5x) in directory-spec 5a.11 and 5c.8 (a member
//   alone sends its JOINs and its card to its reachable contacts first, one a network first; a high NEIGHBOR takes the place of
//   the neighbour that holds the guard; a key new to a member is pushed at once to two neighbours; a head's source proves it
//   gives the cards it lists; a deaf minute asks a member not asked in 10 minutes); make_swarm's caches as 5a.11 (2) writes them: 8 contacts drawn among the reachable devices
//   when the world has 8, each with its flag
//   v17 (round 339's helper, 19 Nov): its version only; the protocol's (mt-dir headers: mt-node v9.5w) in directory-spec 5a.10
//   (every NEIGHBOR with its sender's card; a deaf minute asks one member outside its view for a SYNC; the cards a SYNC brought
//   count against the neighbours that never named them; a member alone sends its card to its contacts, 8 with the JOINed)
//   v16 (round 335's helper, 19 Nov): the protocol's (mt-dir headers: mt-node v9.5v) in directory-spec 5a.9 (a silent
//   neighbour judged item by item); HV4's draws begun while a head's asks to its honest entry waited on that session's
//   opening count as one (decision 161; directory-spec 5c.7), the old count kept in its line
//   v15 (round 333's helper, 19 Nov): its version only; the protocol's (mt-view.h: mt-node v9.5u) in directory-spec 5c.6 (a
//   head reads an entry's SAMPLE answer against the draw its ids fit, of the draws that owe it)
//   v14 (round 331's helper, 19 Nov): decision 154 in the checks: D-03's goodbye 0.5 s in 95 of 100 head-trials and 1 s in
//   all; D-06's and P44's oracle sampled each second over the 5 s before a check and intersected; HV1's heads 8 contacts; D-07's
//   cone or strict newcomer from its first session up (D-01's way); a message waiting for a session still opening dropped when
//   that session closed (its sender or receiver gone: 11.2); an act never moves the idle sweep; the protocol's (mt-node v9.5t)
//   in directory-spec 5a.6 (a death's card kept apart; SYNC carries the deaths), 5a.7 (three JOINs; a silent neighbour
//   dropped), 5a.8 (the cut rule by a share of PINGs) and 5b.4 (a lone GRAFT asked twice)
//   v13 (round 329's helper, 19 Nov): decision 152 in the checks: SW6 at 5 s p95; D-06's and P44's oracle orders a key last
//   for a salt only where a source of the head serving it holds it so itself (12.5), and counts a joiner from its first
//   session to a member up (an open one from its card; at most 60 s after it came online); the protocol's (dir-proto.h,
//   mt-view.h: mt-node v9.5s) in directory-spec 5a.5 (a goodbye to its measurers over a session up: `up_of`) and 5c.5
//   v12 (round 328, 19 Nov): decision 150 (D-01 from a cone or strict joiner's first session up, its opening reported; D-07n
//   95 of 100 in 30 s and all in 60 s); SP4's heads, I5's view and RL1's relays as their rules say; SP6's EXVF at 71; the
//   protocol's (mt-swarm.h, mt-view.h, mt-spread.h, dir-proto.h: mt-node v9.5r) in directory-spec 5a.4, 5b.3, 5c.4, 12.10
//   v11 (round 326, 19 Nov): the causes of round 325's failures, each named where it was fixed: D-02 asks a source (an open
//   session), D-03 counts the heads that ranked the member, D-05's oracle ranks the case's hostile sources too; the
//   protocol's (dir-proto.h, mt-swarm.h, mt-view.h: mt-node v9.5q) in directory-spec 5a.3, 5c.3 and 5.1c
//   v10 (09.2, directory-spec 14): the directory by unit: a member's run is one key's DirNodes on one device, one a unit, its
//   stand-in card's run (its first unit, a span) in each; a run over R_MAX refused by every core (UN5); UN4 gives the
//   head's own counts of a model of units to mt-advice.h's fill (the adjacency tie)
//   v8 (03.10, directory-spec 13): the dial-back (mt-dialback.h) for the nodes that ask it (RL1): an address is the device's
//   index, the 'B' a raw datagram from the third node (its router rule: an open device takes it, the others only from a
//   device they sent a raw datagram to in 30 s), "contacted" any session or raw datagram ever between the two devices
//   v7 (03.9, directory-spec 12): a model's availability: a head of B blocks on one device, mt-avail.h's Model over each node's
//   avail_block every 0.5 s (the line up when a frame came in 15 s); the oracle orders last a key whose device crashed twice in an
//   hour (a member's TOP does: 12.5); the hostile counts_lie (AV3, AV3b)
//   v6 (03.3, directory-spec 3a): the TWICE made at step 5, carried as kind 5 in pieces and kept for a known key (TW1); a SYNC
//   entry carries a 4-byte hash of its bytes (two versions of one id are fetched and seen); the head's view after its measure by weight
//   v5 (03.8, directory-spec 5c and 11): a head's view by mt-view.h (SAMPLE, OBSERVE, TOP, UPDATE, MPING); a session idle
//   30 s closes (a standing one never: WH1's link partner); the stand-in card's room and claim; a head's "view" in the cases
//   is its ranked set, checked against an oracle (the TOP rule over the truth); D-04 and D-05 set the sources by a test switch
//   v4 (03.7, directory-spec 5b): cards spread by mt-spread.h (lazy push, GRAFT at once, SYNC_HASH; --spread plumtree:
//   step B); the frame's `C` gone; a frame's bytes by dir-proto.h's msg_wire (a stand-in card 650, GOSSIP, JOIN and
//   FORWARDJOIN included); a device back online starts with an empty store (9a.4); one key may hold two blocks (SP4: a
//   message to it goes to the node whose swarm id its header names); plan 06's items (EXEV, EXVF) with stand-in signatures
//   v3 (03.6, directory-spec 5a): a node ticks every --tick-ms (100: SWIM's period is 500 ms); a `slow` device handles
//   every message it receives 2 s late (Lifeguard's case, its timers on time); a sleeping device (SW7) neither ticks nor
//   receives; a device back online restarts (its swarm's state cleared, its incarnation raised); the signatures are
//   dir-proto.h's stand-in (the emulator's hostile nodes never forge: named); a key's network is its device's ASN label,
//   young 10% of the honest keys and every hostile one (9a.2), its path relayed when a side is strict
//   prints one JSON line a case (and appends it to OUT): {"case", "seed", "pass", "rule", "measures", "trace", ...}
//
// The model (directory-spec 11.1, from 9a.2's numbers):
//   - a device: a region, an ASN label, a router class: open 15%, cone 45%, strict 40% (--classes). A pair's one-way
//     trip is fixed for the pair, 5-40 ms in one region, 60-150 ms across (--delay-ms); each message x U(0.9, 1.1),
//     drawn on its own (in-order delivery would hide faults).
//   - nothing reaches a pair without its session. A session opens when the first message is sent: direct when a
//     side is open (1 trip), introduced when both are cone (3 trips), relayed when a side is strict (1-20 s drawn,
//     and every message then takes a detour of 5-40 ms fixed a pair). Messages sent while it opens wait for it. A dial
//     to a device that is gone fails (nothing is delivered). A device that goes offline closes its sessions.
//   - bytes: a datagram's overhead 62 (IPv4+UDP 28, the seal 33, D's user byte 1); a card 650; a new session 1,000
//     each way; the link's KEEP 87 bytes every --keep-s (1 s) each way on an open session, summed when it closes.
//   - loss: --loss a datagram, drawn on its own. Partitions: G groups by device index, nothing crosses between T0 and
//     T1 seconds (P44 sets its own groups).
//   - the fake DHT: M nodes with 64-bit ids (NAMED SHORTCUT: BitTorrent's are 160 bits; 64 bits keep the XOR order for
//     M <= 10^6 without a big-number type; a 20-byte meeting point is its first 8 bytes, big-endian), Kademlia's tables
//     (K 20, drawn from the ids really in each bucket, as tools\chain-sim\dirsim.py), a one-way trip of 20-150 ms a DHT
//     node (NOT VERIFIED), BEP 5's get_peers and announce_peer: at most 100 entries a key a node, kept 30 minutes, a full
//     list replaced at random (NOT VERIFIED against a real node: 03.12 reads libtorrent's storage). Hostile DHT nodes
//     ('random', 'near', 'tight' as dirsim.py) answer a lookup with the hostile ids closest to its target, hide every
//     honest entry and drop announcements; with announce-flood they answer the flooders' identities.
//   - v2 (03.5): the DHT client is mt-node's (directory-spec 5.1): 3 disjoint paths (--dht-paths), alpha 3 a path, each
//     keeping 24 and ending with its 8 closest unsuspected; the density check from tools\mt-dir\dir-meet.h with N
//     estimated per client from 3 lookups of targets it drew itself (cached; --no-density turns it off). Raw datagrams
//     (a Q and its answer: outside the sessions) reach an `open` device, or one that sent a raw datagram to the sender
//     in the last 30 s (its router's answer path); an address is "NET|key" (NET the device's ASN label).
//   - hostile directory nodes (--hostile): mute, liar-suspect, old-cards, hide, twice, join-flood, fake-swarm (in the
//     node, dir-proto.h), flap (here: offline 30 s, online 30 s), announce-flood:X (here: X entries of colluders'
//     identities for each honest announce). Pass rules hold at 20%; run_dir.py also runs 50% and 80% to report.
// THE NODE BODY (dir-proto.h): 03.5's search (finding a swarm) on the frame of 03.4: cases D-01, D-02, D-03's goodbye,
// I3, D-07, D-07n and WH1 are its targets now; the others wait for 03.6-03.8. A case's rule is never tuned to the emulator.
#include "dir-proto.h"
#include "../mt-link/mt-advice.h"   // v10 (directory-spec 14.6): UN4's adviser, the one mt-node runs
#include "../crypto/monocypher/monocypher.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <vector>
using namespace dir;

static const char * EMU_VERSION = "dir-emu v50k (round 986c: directory-spec 5c.23 as built, the head's view in two halves, behind --two-halves 1 (off by default: with it off the world is v50j's, the selftest HN's (A) checks RB (J)'s record); the --dir-selftest line HN; the cases HN1 to HN4, written and never run, each with two_halves on in its own world); v50j's, round 984: no line of the emulator or of a header it includes changed, rebuilt with every program of the round; v50i's, round 983: directory-spec 10.17.5's cases HF1 to HF6 of the look for a model's holders, written and never run, and the selftest lines LK and KC; with them unasked a run is v50h's; v50h's, round 977: directory-spec 5c.19 in the tree behind switches that are off: --recover 1, --recover-parts LIST, --rb-hear-run 0|1, --rb3-blips and --rb4 1, the cases RB1 to RB5 and the selftest line RB; with none given the world is v50g's to the event and the case line has no recover object; mt-spread.h's kind 6 (5b.5) and dir-proto.h's meet6 (5.1e) are off and not set here; v50g's (round 974): a quiet node holds dir-proto.h's no_announce and announces by neither way, as mt-node v9.8y, directory-spec 13.8's mend of DQ-I3; v50f's: --quiet-share P, a share of quiet members drawn by device from the run's seed, each configured as mt-node's --dir-quiet, directory-spec 13.8 and 11.2; 0, the default: off, v50e's world; the case line's quiet object, D-03's split, the selftest QM; v50e's: round 969: built on mt-swarm.h, mt-view.h and mt-weights.h with quiet_conf, ages_text and their self checks added, directory-spec 10.16 and 13.8; nothing of the emulator itself changed, no switch for quiet members yet; v50d's: round 967: the case line's swim says how many honest members its sums are over and the left-out nodes' own counts, open item G.27; v50c's: round 944c: D-03 takes --head-trace, a NAMED TEST READ (open item G.52), with each late head's source slots (SRCS); v50's: round 944: one ticket holder short, DEAD --short-one-s after the SUSPECT (directory-spec 5a.27, DIR-I112; mt-swarm.h's swarm_susp_time; 0, the default: off, v49a's timer); the selftest SH; v49a's: round 907: the ranked set kept a second by the head's own working only, a read keeps nothing (directory-spec 5c.18, DIR-I108; mt-view.h); --rank-read 1, a NAMED TEST READ of every head each second through the read path; the selftest RK; v48g's: round 877: NAMED TEST READS, nothing in the world changes: --dht-log, every DHT request, its answer and each raw datagram's fate; --cache-log, each member's return with its contacts and the cache its host would have written, online at the return, its lookups and its first neighbour (D-06, P44); v48f's: round 827: directory-spec 5c.15 (1b), an MPONG of any MPING of the key's last measure, however late, hears it, on by default where --unheard 1 turns 5c.15 on, --uh-late 0 v48e's world; --dir-selftest runs KA and UH; P44's and D-06's NEW uh_late; v48e's: round 826: directory-spec 5c.14 (4c), an ALIVE that ends an apart-keeping ends it whole, on by default, --apart-whole 0 v48d's world; --dir-selftest runs KA; v48d's: round 823: NAMED TEST READS, nothing in the world changes: --uh-log, --head-trace, --top-trace, D-06's wrong head-minutes by view_why's classes; v48c's: round 821: the headers mt-node v9.8i's, decision 266: 5c.15 off by default, --unheard 1 turns it on; v48b's: round 819: the headers mt-node v9.8h's, round 817's code mended: a head's prune keeps its sources' cards again (v48 let them go); D-06's measures unheard_out, reheard, unheard_doubt; v48's: round 817: the headers mt-node v9.8g's, 5c.15: a ranked key answering no MPING of two measures, the second with a control, ranked no more until heard again; --unheard, P44's unheard_out, reheard, unheard_doubt; v47's: round 811: the headers mt-node v9.8c's, 5a.25: a member alone, its contacts spent, JOINs the keys that reached it, its passive view and its fresh cards' keys; its goodbye to every key that reached it or is passive over a session up; --lone-extra, --bye-heard, swim's lone_joins and bye_heard; v46c's: round 809: a NAMED TEST READ, reported only: --absent-log OUT, P44's members demanded and absent from a head's view, a line each with the head's sources and the member's own view; v46b's: round 801: a NAMED TEST READ, reported only: --key-trace's O lines with their fate, NEW I lines (frames to the node), F lines (FORWARDJOINs of its card), K lines (its own swarm steps); v46's: round 800: the headers mt-node v9.7y's, mt-advice.h's adviser never proposes a 9th run of the device's key (3a.5b, DIR-I87): UN4 without the template stops at 8 runs; v45's: round 729: the headers mt-node v9.7x's, the suspicion's tries their own cap and a lone accuser's DEAD of an untried suspicion tried at once (5a.24), --stry-gap-s, --stry-at-dead, swim's susp_at_dead, susp_held_end; v44b's: round 728: a NAMED TEST READ, reported only: P44's and D-06's --key-trace NODE OUT, one node's swarm steps at every node, its frames, its active view and its ticket holders by group; v44's: round 727: the headers mt-node v9.7w's, directory-spec 3a.5b (B.45): a device is a host, its key count over its nodes (K_MAX blocks a key), NEW case KC1; v43b's: round 726: a NAMED TEST READ, reported only: a member ranked while gone 5 s traced at its head, P44's gone_trace_split and gone_trace_after, D-06's gone_trace, --gone-log OUT; v43's: round 725: the headers mt-node v9.7v's, 5c.14 (4b): an ALIVE that raises a key held ALIVE tells the store too, and only an ALIVE that ends an apart-keeping brings a card back; v42b's: round 724: a NAMED TEST READ, reported only: --sw-trace OUT, SW1's false-DEAD episodes of 20 s or more written with both sides' suspicion steps (mt-swarm.h's trace hook, unset elsewhere); v42's: round 722: the headers mt-node v9.7u's, a key new to an observer's TOPs sent with its kept ALIVE (5c.14), --top-alive, swim's top_alive and top_alive_again; v41b's: round 719: a NAMED TEST READ, reported only: P44's absent members traced at their head, absent_trace_split and absent_trace_after (listed now by a source of the head, held DEAD or LEFT by the head, their card kept apart there, all three, held ALIVE there, unknown there), and view_why's other-side count restored (round 714's read had left it inside a comment); v41's: round 718: the headers mt-node v9.7t's, the suspicion's try (5a.23), --susp-try-s, swim's susp_entries, susp_tries, susp_ok, susp_alive_first, susp_dead_first, susp_noans, try_proofs; v40's: round 714: the headers mt-node v9.7s's, a subject answers a try of a record it has seen (5a.22 rule 2), swim's self_again; P44's absent members ALIVE at a source split by whether a source holding them ALIVE holds their card; v39c's: round 713: P44's absent members counted by what the head's sources hold, reported only: absent_by_split, absent_by_after; v39b's: round 712's mend: the 5-minute random try counted from the member's start and drawn among entries tried once; round 712: the headers mt-node v9.7r's, a holder tries its DEAD again (5a.22), --retry-keep-s, swim's retry_sent, retry_ok, retry_streak; v38b's: round 708's mend: a self-dropped accusation leaves the seen set; round 708: the headers mt-node v9.7q's, an accuser flagged by three subjects voided, a subject raising nothing for an accusation nobody took, the proof to a stale forwarder and to the subject's heads (5a.21), --void-k, swim's voided_drop, self_drop, proofs_sent, withdrawn; v37's: round 707: the headers mt-node v9.7p's, the self-check every 30 s and its streak after a hit (5a.20); v36's: round 706: P44's misses by reason (gone ranked, demanded absent, demanded unranked), reported; v35's: round 702: P44's reported counts of the other side still ranked and held ALIVE across the cut; SP1's and SP3's reported measures: DIR-I17's own set, the honest members connected to the issuer through honest members over the active views (reached_connected, missing, cut_off), the pass rule unchanged; v34's: round 539: the headers mt-node v9.7j's, a source's OBSERVE renewed once a minute (5c.13); v33's: round 537: the headers mt-node v9.7h's, a beaten event's piggyback stops (5a.19); v32's: round 535: OB1 mended: a source counted once it answered a TOP, the TOPs' causes counted, --heads 100 the world that fits; v31's: round 528: the headers mt-node v9.7b's, a probe's third PING with its second and a 1.5-s floor (5a.18); --ping-gap 1 --dead-floor-s 2.5 give v30's probe; v30's: round 526: the headers mt-node v9.7a's, a refused OBSERVE paced (5c.12), --pace 0 the old rule, NEW OB1; v29's: round 523: the headers mt-node v9.6z's, a TWICE announced before its key's card pulled once known (3a.4), a speaker's heads apart from its evidence (5b); TW1 counts twice_late; v28's: round 521: the headers mt-node v9.6x's, the order key of 10.14 unset here so v27's order; D-05 takes --hostile; v27's: the headers mt-node v9.6h's, directory-spec 5a.17: a late ACK teaches its target's answer time, the probe's last PING waits for it, 3 s at most; per-frame bytes; v26's: 5a.16: the others void an accuser only on its subject's flag, a probe of three PINGs, DEAD at once never before the floor (2.5 s), only a higher incarnation beats a SUSPECT; v25's: SP3c, crashes under 5% loss; v24's headers, mt-node v9.6d: a record seen 30 s or more before, sent again, answered with the ALIVE that beats it; v23's: a record of a lower incarnation answered only with an ALIVE signed after its mark on the subject's own clock; v22's: a card carried in a FORWARDJOIN is that neighbour's from us, a record older than a held card ignored, a record beaten by an ALIVE held answered with it; TW1 by m6, D-06 and P44's TOP without the grace; v21's: S-04 takes a card's first field 11 or 17 inside its 10 s; v20's: a held and wanted block's head view from its member core; v19's: a quiet neighbour asked for our own card, a spent cache searches, drops counted; v18's: a joiner's reachable contacts first, the guard's move, news eagerly, a source proves it gives, a deaf ask drawn from all, caches of reachable members)";
static const int OVH = 62, HANDSHAKE_B = 1000, KEEP_B = 87;
enum { OPEN = 0, CONE = 1, STRICT = 2 };
enum { E_DELIVER = 0, E_TICK = 1, E_ACT = 2, E_DHT = 3, E_RAW = 4 };
static uint64_t be64(const std::string & p) { uint64_t v = 0; for (int i = 0; i < 8 && i < (int) p.size(); i++) v = (v << 8) | (uint8_t) p[(size_t) i]; return v; }   // a 20-byte point's first 8 bytes: the fake DHT's 64-bit id space
static std::string emu_blk(uint16_t b) { std::string s(16, 'E'); put_u(s, b, 2); put_u(s, b, 2); return s; }   // the emulator's blocks: one model, layer b to b (DirNode's default blk_of)

static uint64_t smix(uint64_t x) { x += 0x9E3779B97F4A7C15ull; x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull; x = (x ^ (x >> 27)) * 0x94D049BB133111EBull; return x ^ (x >> 31); }
static uint64_t hmix(uint64_t a, uint64_t b, uint64_t c = 0) { return smix(a ^ smix(b ^ smix(c + 0x51ED27))); }
static double u_of(uint64_t h) { return (h >> 11) * (1.0 / 9007199254740992.0); }
struct Rng {   // xoshiro256**
    uint64_t s[4];
    explicit Rng(uint64_t seed) { uint64_t x = seed; for (auto & v : s) { x = smix(x); v = x; } }
    static uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
    uint64_t next() { const uint64_t r = rotl(s[1] * 5, 7) * 9, t = s[1] << 17; s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = rotl(s[3], 45); return r; }
    double u() { return u_of(next()); }
    double range(double a, double b) { return a + (b - a) * u(); }
    uint64_t below(uint64_t n) { return n ? next() % n : 0; }
    double expo(double mean) { double x = u(); if (x < 1e-12) x = 1e-12; return -mean * std::log(x); }
};

struct Opt {
    int rank_read = 0;   // v49a (round 907): --rank-read 1, every head read each second through the read path (5c.18, DIR-I108 (2))
    std::string kase = "DE0", json, hostile, dht_hostile, partition, crash_log, sw_trace, gone_log, absent_log, key_trace_out, uh_log, head_trace, top_trace; int key_trace = -1; bool apart_whole = true;   // v48e (round 826): NodeConf's apart_whole (5c.14 (4c))   // (v25: crash_log, SP3c's line a crash; v42b: sw_trace, SW1's episodes traced; v43b: gone_log, P44's and D-06's members ranked while gone, a line each)
    std::string dht_log, cache_log;   // v48g (round 877): NAMED TEST READS (D-06, P44)
    uint64_t seed = 1; int nodes = -1, heads = -1, regions = 4, asn = 20, dht_nodes = -1, n_dir = 96, trials = -1, dht_paths = 3; bool no_density = false;
    double tick_s = 0.1, slow = 0; swarm::SwarmConf sw;   // v3 (03.6)
    spread::SpreadConf sp;   // v4 (03.7)
    view::ViewConf vw;       // v5 (03.8)
    double quiet_share = 0;  // v50f (round 974; directory-spec 13.8): --quiet-share P, the percent of devices whose members are quiet; 0: none, no path below is taken
    int recover = 0, rb_hear_run = 1; std::string recover_parts, rb3_blips = "8,9,20";   // round 977 (round 922b's copy patch in the tree; directory-spec 5c.19): ViewConf's rb1-rb3 (0 and no parts: off, the world and the traces without it); RB3's blips
    double minutes = -1, loss = 0, d_lo = 5, d_hi = 40, a_lo = 60, a_hi = 150, c_open = 15, c_cone = 45, c_strict = 40, keep_s = 1.0;
    size_t max_inflight = 3000000;   // the memory guard (the guide's section 2: never make Windows page): ~360 MB of events
    double max_cards = 6e6;          // and the cards held, estimated before a case is built (~150 bytes each: ~900 MB)
};

// v50f (round 974; directory-spec 13.8, DQ-I1 to DQ-I4; 11.2): the quiet members of a run. The draw is a hash of the run's seed
// and the device's index (its own salt): no draw of the run's stream is taken for it, at any share. The configuration is
// mt-node's --dir-quiet to the letter (dir_node_make and quiet_offer_rule there): the two headers' quiet_conf, the door never
// said reachable to the core, no relay offer. The dial-back is left as the case gave it (mt-node keeps it on), so a core's
// second way to announce (dir-proto.h's meet_tick: a dial-back that says reachable) stays as the header has it: what a
// quiet node announces is counted (quiet_announces), not hidden
static bool quiet_drawn(uint64_t seed, int d, double share_pct) { return share_pct > 0 && u_of(hmix(seed, (uint64_t) d, 0x51E7)) * 100.0 < share_pct; }
static void quiet_node_conf(NodeConf & c) { swarm::quiet_conf(c.sw); view::quiet_conf(c.vw); c.reachable = false; c.relay_offer = false; c.no_announce = true;   /* v50g (round 974; 13.8, DQ-I3): not through its dial-back's verdict either */ }
static bool quiet_emu_selftest(std::string & why) {   // pure: figures and the draw, no world
    auto bad = [&](const char * w) { why = w; return false; };
    if (!swarm::quiet_selftest(why)) return false;
    NodeConf d, q; q.reachable = true; q.relay_offer = true; q.dialback = true; quiet_node_conf(q);
    if (q.sw.active != 2 || q.sw.period_s != d.sw.period_s * 10 || q.sw.shuffle_s != d.sw.shuffle_s * 10 || q.vw.obs_cap != 0 || q.reachable || q.relay_offer || !q.no_announce || d.no_announce) return bad("a quiet node's configuration is not mt-node's --dir-quiet (a view of 2, its own periods ten times, no observer, no announce, no offer)");
    if (!q.dialback || q.member != d.member || q.sw.ticket_renew_s != d.sw.ticket_renew_s || q.sw.probe_timeout_s != d.sw.probe_timeout_s || q.vw.renew_s != d.vw.renew_s || q.vw.top_n != d.vw.top_n || q.reissue_s != d.reissue_s) return bad("the quiet configuration changed a value it must leave (DQ-I1; the dial-back as the case gave it)");
    for (uint64_t s = 1; s <= 3; s++) { int n0 = 0, n30 = 0, n100 = 0;
        for (int dv = 0; dv < 10000; dv++) { n0 += quiet_drawn(s, dv, 0) ? 1 : 0; n30 += quiet_drawn(s, dv, 30) ? 1 : 0; n100 += quiet_drawn(s, dv, 100) ? 1 : 0;
            if (quiet_drawn(s, dv, 10) && !quiet_drawn(s, dv, 30)) return bad("a device quiet at 10 percent is not quiet at 30"); }
        if (n0 != 0 || n100 != 10000) return bad("a share of 0 draws a quiet device, or a share of 100 leaves one out");
        if (n30 < 2700 || n30 > 3300) return bad("a share of 30 percent over 10,000 devices is outside 2,700 to 3,300"); }
    return true;
}

// ---------------------------------------------------------------- the fake DHT
struct Dht {
    static const int K = 20, ALPHA = 3, STORE_MAX = 100, ANSWER_MAX = 50; static constexpr double KEEP_S = 1800;
    uint64_t seed = 0; std::vector<uint64_t> ids; std::vector<char> bad; std::vector<int> ow_ms; std::vector<int> honest;
    std::map<uint64_t, std::vector<int>> btab, hclose;
    struct Entry { std::string key; int64_t t; };   // key: the announcer's address ("NET|key")
    std::map<std::pair<int, uint64_t>, std::vector<Entry>> store;
    int flood_x = 0; std::vector<std::string> flood_keys; size_t flood_next = 0;   // (flood_keys: the colluders' addresses)
    int paths = dirmeet::PATHS; bool density = true; std::map<int, double> nest; uint64_t n_suspects = 0, n_lookups = 0;   // v2 (03.5): mt-node's client
    void build(int m, uint64_t sd, const std::string & kind, double share, const std::vector<uint64_t> & targets) {
        seed = sd; Rng r(hmix(sd, 0xD47)); std::vector<uint64_t> h; for (int i = 0; i < m; i++) h.push_back(r.next());
        std::sort(h.begin(), h.end()); std::vector<uint64_t> ground;
        for (uint64_t T : targets) {
            if (kind == "near") for (int i = 0; i < 20; i++) ground.push_back(T ^ (r.next() >> 24));   // 20 ids closer than any honest one
            else if (kind == "tight") {   // 60 ids only as close as the 20 closest honest ones
                std::vector<uint64_t> d; for (uint64_t x : h) d.push_back(x ^ T); std::nth_element(d.begin(), d.begin() + 19, d.end());
                const uint64_t d20 = d[19] ? d[19] : 1; for (int i = 0; i < 60; i++) ground.push_back(T ^ (r.next() % d20));
            }
        }
        std::vector<std::pair<uint64_t, char>> all; for (uint64_t x : h) all.push_back({ x, (char) (r.u() < share && !kind.empty()) }); for (uint64_t x : ground) all.push_back({ x, 1 });
        std::sort(all.begin(), all.end()); all.erase(std::unique(all.begin(), all.end(), [](const std::pair<uint64_t, char> & a, const std::pair<uint64_t, char> & b) { return a.first == b.first; }), all.end());
        for (auto & p : all) { ids.push_back(p.first); bad.push_back(p.second); ow_ms.push_back(20 + (int) (hmix(sd, p.first, 0x0E) % 131)); }
        for (int i = 0; i < (int) ids.size(); i++) if (!bad[i]) honest.push_back(i);
    }
    const std::vector<int> & bucket(int i, int b) {   // node i's known nodes of bucket b (its first b bits shared, bit b not)
        const uint64_t key = (uint64_t) i << 8 | (uint64_t) b; auto it = btab.find(key); if (it != btab.end()) return it->second;
        const uint64_t x = ids[i]; const int sh = 63 - b;
        const uint64_t hi_part = sh == 63 ? 0 : (x >> (sh + 1)) << (sh + 1), lo = hi_part | ((((x >> sh) & 1) ^ 1) << sh), span = 1ull << sh;
        const size_t a = std::lower_bound(ids.begin(), ids.end(), lo) - ids.begin();
        const size_t z = (lo + span < lo) ? ids.size() : (size_t) (std::lower_bound(ids.begin(), ids.end(), lo + span) - ids.begin());
        std::vector<int> pick; for (size_t j = a; j < z; j++) pick.push_back((int) j);
        if ((int) pick.size() > K) { Rng r(hmix(seed, (uint64_t) i, (uint64_t) b)); for (int j = 0; j < K; j++) std::swap(pick[j], pick[j + r.below(pick.size() - j)]); pick.resize(K); }
        return btab[key] = pick;
    }
    std::vector<int> closest_known(int i, uint64_t T, int n) {
        std::vector<int> out; const uint64_t d0 = ids[i] ^ T; int bl = 0; for (uint64_t v = d0; v; v >>= 1) bl++;
        const int b = d0 ? 64 - bl : 63;
        for (int bb = std::min(b, 63); bb >= 0; bb--) { const auto & v = bucket(i, bb); out.insert(out.end(), v.begin(), v.end()); if ((int) out.size() >= 3 * n) break; }
        for (int bb = b + 1; bb < std::min(64, b + 12); bb++) { const auto & v = bucket(i, bb); out.insert(out.end(), v.begin(), v.end()); }
        std::sort(out.begin(), out.end()); out.erase(std::unique(out.begin(), out.end()), out.end()); out.erase(std::remove(out.begin(), out.end(), i), out.end());
        std::sort(out.begin(), out.end(), [&](int p, int q) { return (ids[p] ^ T) < (ids[q] ^ T); }); if ((int) out.size() > n) out.resize(n); return out;
    }
    const std::vector<int> & hostile_closest(uint64_t T) {
        auto it = hclose.find(T); if (it != hclose.end()) return it->second;
        std::vector<int> v; for (int i = 0; i < (int) ids.size(); i++) if (bad[i]) v.push_back(i);
        std::sort(v.begin(), v.end(), [&](int p, int q) { return (ids[p] ^ T) < (ids[q] ^ T); }); if ((int) v.size() > K) v.resize(K); return hclose[T] = v;
    }
    // v2 (03.5, directory-spec 5.1): `paths` disjoint paths (S/Kademlia; mt-node's dht_start_disjoint): the start nodes
    // sorted by distance and dealt to the paths in turn; a node learned by a path belongs to it (no node asked by two);
    // alpha 3 a path among its 8 closest unsuspected; each keeps 24; the answer: each path's 8 closest unsuspected that
    // answered, sorted. N > 0: the density check (dir-meet.h; rank = the place in the path's list, suspects counted).
    // fs: the shares of every node asked (for an N estimate)
    std::vector<int> lookup(uint64_t T, Rng & r, int64_t & cost_us, double N, std::vector<double> * fs = nullptr) {
        n_lookups++; const int P = std::max(1, paths);
        auto dist = [&](int x) { return ids[(size_t) x] ^ T; };
        auto sus = [&](int rank1, int x) { return N > 0 && dirmeet::suspect(dirmeet::frac_u64(ids[(size_t) x], T), rank1, N); };
        std::vector<int> seeds; for (int j = 0; j < 3 * P && !honest.empty(); j++) seeds.push_back(honest[r.below(honest.size())]);
        std::sort(seeds.begin(), seeds.end(), [&](int a, int b) { return dist(a) < dist(b); }); seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
        std::map<int, int> owner; std::vector<std::vector<int>> cand((size_t) P); std::vector<std::set<int>> asked((size_t) P);
        for (size_t j = 0; j < seeds.size(); j++) { const int p = (int) (j % (size_t) P); owner[seeds[j]] = p; cand[(size_t) p].push_back(seeds[j]); }
        for (int round = 0; round < 40; round++) {
            int worst = 0; bool any = false;
            for (int p = 0; p < P; p++) {
                std::vector<int> & cv = cand[(size_t) p]; std::vector<int> pick; int good = 0;
                for (size_t k = 0; k < cv.size() && good < dirmeet::PATH_K; k++) { const int x = cv[k]; if (sus((int) k + 1, x)) continue; good++; if (!asked[(size_t) p].count(x) && (int) pick.size() < ALPHA) pick.push_back(x); }
                for (int x : pick) {
                    asked[(size_t) p].insert(x); any = true; worst = std::max(worst, 2 * ow_ms[(size_t) x]);
                    const std::vector<int> ans = bad[(size_t) x] ? hostile_closest(T) : closest_known(x, T, K);
                    for (int q : ans) { if (owner.count(q)) continue; owner[q] = p; cv.push_back(q); }   // disjoint: the path that learned it first
                }
                std::sort(cv.begin(), cv.end(), [&](int a, int b) { return dist(a) < dist(b); }); if ((int) cv.size() > dirmeet::PATH_KEEP) cv.resize(dirmeet::PATH_KEEP);
            }
            if (!any) break; cost_us += (int64_t) worst * 1000;
        }
        std::vector<int> out;
        for (int p = 0; p < P; p++) { int good = 0; const std::vector<int> & cv = cand[(size_t) p];
            for (size_t k = 0; k < cv.size() && good < dirmeet::PATH_K; k++) { const int x = cv[k]; if (sus((int) k + 1, x)) { n_suspects++; continue; } if (asked[(size_t) p].count(x)) { out.push_back(x); good++; } } }
        if (fs) { std::vector<double> v; for (int p = 0; p < P; p++) for (int x : asked[(size_t) p]) v.push_back(dirmeet::frac_u64(ids[(size_t) x], T)); std::sort(v.begin(), v.end()); *fs = v; }
        std::sort(out.begin(), out.end(), [&](int a, int b) { return dist(a) < dist(b); });
        return out;
    }
    double n_est(int client, Rng & r, int64_t & cost_us) {   // 5.1: N from 3 lookups of targets the client drew itself (never the point looked up), cached
        auto it = nest.find(client); if (it != nest.end()) return it->second;
        std::vector<double> e; int64_t worst = 0;
        for (int k = 0; k < 3; k++) { std::vector<double> fs; int64_t c = 0; lookup(r.next(), r, c, 0, &fs); worst = std::max(worst, c); const double v = dirmeet::n_estimate(fs); if (v > 0) e.push_back(v); }
        cost_us += worst; const double N = dirmeet::median(e); nest[client] = N; return N;
    }
    void put(int node, uint64_t T, const std::string & key, int64_t now, Rng & r) {
        auto & v = store[{ node, T }];
        v.erase(std::remove_if(v.begin(), v.end(), [&](const Entry & e) { return now - e.t > (int64_t) (KEEP_S * 1e6); }), v.end());
        for (auto & e : v) if (e.key == key) { e.t = now; return; }
        if ((int) v.size() >= STORE_MAX) v[r.below(v.size())] = { key, now }; else v.push_back({ key, now });
    }
    void announce(const std::string & key, uint64_t T, int64_t now, Rng & r, int64_t & cost_us, int client) {   // at the 8 closest unsuspected of the point
        const double N = density ? n_est(client, r, cost_us) : 0; const std::vector<int> near = lookup(T, r, cost_us, N); int worst = 0, k = 0;
        for (int p : near) { if (k++ >= dirmeet::PATH_K) break; worst = std::max(worst, 2 * ow_ms[(size_t) p]); if (bad[(size_t) p]) continue; put(p, T, key, now, r);
            for (int x = 0; x < flood_x && !flood_keys.empty(); x++) put(p, T, flood_keys[flood_next++ % flood_keys.size()], now, r); }
        cost_us += (int64_t) worst * 1000;
    }
    std::vector<std::string> get_peers(uint64_t T, int64_t now, Rng & r, int64_t & cost_us, int client) {   // the union of each path's 8 closest unsuspected (BEP 5: the values come with the walk's own answers)
        const double N = density ? n_est(client, r, cost_us) : 0; const std::vector<int> near = lookup(T, r, cost_us, N); std::vector<std::string> out; std::set<std::string> seen; int worst = 0;
        for (int p : near) {
            if (bad[p]) { for (int j = 0; j < ANSWER_MAX && !flood_keys.empty(); j++) { const std::string & k = flood_keys[r.below(flood_keys.size())]; if (seen.insert(k).second) out.push_back(k); } continue; }
            auto it = store.find({ p, T }); if (it == store.end()) continue;
            std::vector<Entry> v; for (auto & e : it->second) if (now - e.t <= (int64_t) (KEEP_S * 1e6)) v.push_back(e);
            for (int j = 0; j < (int) v.size() && j < ANSWER_MAX; j++) std::swap(v[j], v[j + r.below(v.size() - j)]);
            for (int j = 0; j < (int) v.size() && j < ANSWER_MAX; j++) if (seen.insert(v[j].key).second) out.push_back(v[j].key);
        }
        for (size_t j = 0; j + 1 < out.size(); j++) std::swap(out[j], out[j + r.below(out.size() - j)]);   // the answer's order: no position favoured
        (void) worst; return out;
    }
};

// ---------------------------------------------------------------- the emulator
struct Ev { int64_t t; uint64_t seq; int type, a, b; std::string bytes; uint64_t sid = 0; };   // (v14: sid, the session a message waited for, 11.2)
struct EvLater { bool operator()(const Ev & x, const Ev & y) const { return x.t != y.t ? x.t > y.t : x.seq > y.seq; } };
struct Dev { int region = 0, asn = 0, cls = OPEN, group = 0; bool online = true; int64_t t_on = 0, online_us = 0; double sent = 0, recv = 0; std::set<int> peers; size_t peers_max = 0; bool head = false; std::vector<int> nodes; int64_t t_off = -1;
             bool slow = false; int64_t sleep_until = -1;   // v3: Lifeguard's slow member (2 s late); SW7's sleep
             int64_t down_until = -1;   // v49a+922 (round 922): its line down until then, a NAMED TEST SWITCH (RB3): the device runs on, every datagram to or from another device lost
             std::map<int, double> fb;   // v27 (round 372): the bytes it sent, by frame type; 0x100 + an event's kind inside EVENTS (0x105 a refuting ALIVE), 0x200 + it inside PING and ACK; 0x300 handshakes, 0x301 KEEPs, 0x302 raw datagrams (read only)
             std::map<int, int64_t> raw_to;
             bool quiet = false;   // v50f (round 974): it holds a quiet member (set only with --quiet-share above 0)
             std::set<int> ever; };   // v8 (03.10): every device it ever had a session with or sent a raw datagram to (8d's contacted set)   // v2: the devices it sent a raw datagram to, and when (its router's answer path: 30 s)
struct Ses { int64_t ready = 0, opened = 0, last = 0; bool relayed = false, standing = false; uint64_t id = 0; };   // v5: its last datagram; a standing one never closes idle; v14: its identity (a message waiting for it)
struct VN { std::unique_ptr<DirNode> p; int dev = 0; std::string key; bool hostile = false, head = false; double t_pub = -1; bool quiet = false; };   // (v50f, round 974: quiet, configured as --dir-quiet)

struct Emu {
    Opt o; uint64_t seed; Rng rng; std::vector<Dev> dev; std::map<int, KeyCap> kcap; std::vector<VN> vn; std::map<std::string, int> by_key;
    std::vector<Ev> heap; uint64_t seqc = 0; int64_t now = 0; std::map<uint64_t, Ses> ses; crypto_blake2b_ctx tr;
    std::map<std::string, std::vector<int>> multi;   // v4: a key held by several nodes (one device, several blocks: SP4)
    std::vector<std::function<void()>> acts; Dht dht; bool dht_on = false; std::set<std::string> hostile_keys;
    int part_g = 0; int64_t part_t0 = 0, part_t1 = 0; int64_t t_sweep = 5000000; uint64_t n_idle_closed = 0;   // v5: idle sessions
    uint64_t n_deliver = 0, n_lost = 0, n_gone = 0, n_part = 0, n_events = 0, n_raw = 0, n_raw_blocked = 0; bool guard = false;
    uint64_t n_quiet_ann = 0;   // v50f (round 974; 13.8, DQ-I3): 'P' requests (an announce at a meeting point) a quiet node gave its host (read only)
    uint64_t ses_ctr = 0, n_wait_dropped = 0;   // v14 (11.2): the sessions made; messages that waited for a session that closed before it was up
    std::map<std::pair<int, int>, std::string> appears_as;   // v2: (a, b) -> the address b reached a at (an alias of a: announce-flood), a's answers to b come from it
    std::function<void(int, const DirEvent &)> on_ev; std::function<void(int, int, int)> on_q;   // on_q: (asked, asker, messages to others)
    std::function<void(int, int, int64_t)> on_open;   // v12 (decision 150): a session made (its two devices, when it is up)
    std::function<void(int, const DirOut &)> on_out;   // v16 (round 335): a message a node sends, before it is sent (read only: HV4's asks)
    std::function<void(int, const std::string &, bool, const std::vector<std::string> *)> on_dht;   // v48g (round 877, read only): a node's DHT request, the case's DHT on, a lookup's answer
    std::function<void(int, int, bool, const char *)> on_raw_fate;   // v48g (read only): a raw datagram (from, to, a Q or not, its fate)
    std::function<void(int, bool)> on_off; std::function<void(int)> on_on;   // v48g (read only): a device going offline (its goodbye or not; before the goodbye), coming online (before its restart)
    std::function<void(int, int, const std::string &)> on_in; std::function<void(int)> on_tick_done;   // v49a+922 (round 922, read only): a message delivered (to, from, its bytes), after the node took it; a node's tick, after it
    uint64_t n_down = 0, n_ses_head = 0;   // v49a+922 (read only): datagrams lost to a line down; sessions a head's device opened
    bool down(int d) const { return dev[(size_t) d].down_until > now; }
    Emu(const Opt & op, uint64_t sd) : o(op), seed(sd), rng(hmix(sd, 0xE)) { crypto_blake2b_init(&tr, 32); }
    double ts() const { return now / 1e6; }
    void push(int64_t t, int type, int a, int b, std::string bytes = std::string(), uint64_t sid = 0) { heap.push_back({ t, seqc++, type, a, b, std::move(bytes), sid }); std::push_heap(heap.begin(), heap.end(), EvLater()); }
    void at(double t_s, std::function<void()> f) { acts.push_back(std::move(f)); push((int64_t) (t_s * 1e6), E_ACT, (int) acts.size() - 1, -1); }
    int draw_cls() { const double x = rng.u() * (o.c_open + o.c_cone + o.c_strict); return x < o.c_open ? OPEN : x < o.c_open + o.c_cone ? CONE : STRICT; }
    int add_dev(int cls) { Dev d; d.cls = cls < 0 ? draw_cls() : cls; d.region = (int) rng.below(o.regions); d.asn = (int) rng.below(o.asn); dev.push_back(d); return (int) dev.size() - 1; }
    int add_node(int d, NodeConf c, bool head = false, const std::string & key_as = std::string()) {
        char k[24]; snprintf(k, sizeof k, "%015llx", (unsigned long long) (hmix(seed, vn.size(), 0x6B) >> 4)); c.key = key_as.empty() ? std::string(k) : key_as;   // 15 characters: kept inside the string (no allocation a card); v4: a key given (SP4)
        char sd[40]; snprintf(sd, sizeof sd, "emu-seed|%016llx", (unsigned long long) hmix(seed, vn.size(), 0x5EED)); c.seed = sd;   // v2: the node's Drbg (one seed, one run)
        c.net = std::to_string(dev[d].asn); c.region = 13 + dev[d].region;   // v2: its network label (its card's hint) and its region (13.. : UTC+0..)
        c.sw = o.sw; c.sp = o.sp; c.vw = o.vw; c.apart_whole = o.apart_whole;   // v3: the membership's timers; v4: the spread's; v5: the view's (the options)
        bool quiet = false;   // v50f (round 974; directory-spec 13.8): with --quiet-share above 0 only. A hostile node is never quiet (its share is the case's); an observer node is quiet only on a device that already holds a quiet member (mt-node: every core of a quiet node)
        if (o.quiet_share > 0 && !c.h.any() && quiet_drawn(seed, d, o.quiet_share) && (c.member || dev[(size_t) d].quiet)) { quiet_node_conf(c); quiet = true; if (c.member) dev[(size_t) d].quiet = true; }
        VN v; v.dev = d; v.key = c.key; v.head = head; v.hostile = c.h.any(); v.quiet = quiet; dev[d].head = dev[d].head || head;
        v.p.reset(new DirNode(c)); v.p->hostile_keys = &hostile_keys; if (v.hostile) hostile_keys.insert(c.key);
        { DirNode * q = v.p.get(); const int me = (int) vn.size();   // v3: the link's facts the membership asks (directory-spec 5a)
          q->net_of = [this](const std::string & k) { auto it = by_key.find(k); return it == by_key.end() ? std::string() : std::to_string(dev[(size_t) vn[(size_t) it->second].dev].asn); };
          q->young_of = [this](const std::string & k) { if (hostile_keys.count(k)) return true; uint64_t h = 1469598103934665603ull; for (char ch : k) { h ^= (uint8_t) ch; h *= 1099511628211ull; } return h % 10 == 0; };
          q->path_of = [this, me](const std::string & k) { auto it = by_key.find(k); if (it == by_key.end()) return 0; const int a = vn[(size_t) me].dev, b = vn[(size_t) it->second].dev; return dev[(size_t) a].cls == STRICT || dev[(size_t) b].cls == STRICT ? 1 : 0; };
          q->rtt_of = [this, me](const std::string & k) { auto it = by_key.find(k); if (it == by_key.end()) return 0.0; const int a = vn[(size_t) me].dev, b = vn[(size_t) it->second].dev; if (a == b) return 0.0;
              const bool rel = dev[(size_t) a].cls == STRICT || dev[(size_t) b].cls == STRICT; return (2.0 * (double) oneway(a, b) + (rel ? 2.0 * (double) detour(a, b) : 0.0)) / 1e6; };
          q->up_of = [this, me](const std::string & k) { auto it = by_key.find(k); if (it == by_key.end()) return false; const int a = vn[(size_t) me].dev, b = vn[(size_t) it->second].dev; if (a == b) return true;   // v13 (directory-spec 5a.5): a session up between the two devices now
              auto s = ses.find(pk(a, b)); return s != ses.end() && s->second.ready <= now; };
          // v8 (03.10, directory-spec 13): the dial-back's I/O: an observed address is the device's index (family 4), the 'B' a raw
          // datagram to that device's first node, a stranger a device never in contact with the asker's
          q->observed_ip = [this](const std::string & k, std::string & ip) { auto it = by_key.find(k); if (it == by_key.end()) return false; ip = std::string(1, '\4'); put_u(ip, (uint64_t) vn[(size_t) it->second].dev, 4); return true; };
          q->send_b = [this, me](const std::string & ip, uint16_t, const std::string & nonce) { if (ip.size() != 5 || ip[0] != 4) return false; const int d = (int) get_u(ip, 1, 4);
              if (d < 0 || d >= (int) dev.size() || dev[(size_t) d].nodes.empty()) return false; send_raw(me, DirOut{ addr_of(dev[(size_t) d].nodes[0]), dialback::b_packet(nonce), true }); return true; };
          q->addr_stranger = [this, me](const std::string & a) { const size_t bar = a.find('|'); if (bar == std::string::npos) return false; auto it = by_key.find(a.substr(bar + 1)); if (it == by_key.end()) return false;
              return !dev[(size_t) vn[(size_t) me].dev].ever.count(vn[(size_t) it->second].dev); };
          q->contacted_ip = [this, me](const std::string & ip) { if (ip.size() != 5 || ip[0] != 4) return false; return dev[(size_t) vn[(size_t) me].dev].ever.count((int) get_u(ip, 1, 4)) > 0; }; }
        v.p->set_key_cap(&kcap[d], (int) vn.size());   // v44 (directory-spec 3a.5b, B.45): the device is the host (kcap, declared before vn, outlives the nodes)
        if (!by_key.count(c.key)) by_key[c.key] = (int) vn.size(); else { auto & mv = multi[c.key]; if (mv.empty()) mv.push_back(by_key[c.key]); mv.push_back((int) vn.size()); }   // (v10: found building UN5: v4's line erased every key's list at once, so a key's second node never got its frames: SP4 owed again)
        dev[d].nodes.push_back((int) vn.size()); vn.push_back(std::move(v));
        const int i = (int) vn.size() - 1; push(now + 1 + (int64_t) (rng.u() * 1e6), E_TICK, i, -1); return i;
    }
    int64_t oneway(int a, int b) {
        const uint64_t h = hmix(seed, (uint64_t) std::min(a, b) << 32 | (uint64_t) std::max(a, b), 0x0A);
        const bool same = dev[a].region == dev[b].region; const double lo = same ? o.d_lo : o.a_lo, hi = same ? o.d_hi : o.a_hi;
        return (int64_t) ((lo + (hi - lo) * u_of(h)) * 1000.0);
    }
    int64_t detour(int a, int b) { return (int64_t) ((5.0 + 35.0 * u_of(hmix(seed, (uint64_t) std::min(a, b) << 32 | (uint64_t) std::max(a, b), 0x0D))) * 1000.0); }
    static uint64_t pk(int a, int b) { return a < b ? ((uint64_t) a << 32 | (uint64_t) b) : ((uint64_t) b << 32 | (uint64_t) a); }
    bool crosses(int a, int b) const { return part_g > 1 && now >= part_t0 && now < part_t1 && dev[a].group != dev[b].group; }
    static size_t wire(const std::string & b) { return OVH + msg_wire(b); }   // v4: dir-proto.h's count (a stand-in card 650)
    static void fb_count(Dev & A, const std::string & b) {   // v27 (round 372): a frame's bytes by its type, and the events inside an EVENTS, PING or ACK frame by kind (a refuting ALIVE apart)
        if (b.empty()) return; const uint8_t t = (uint8_t) b[0]; A.fb[t] += (double) wire(b);
        size_t at = 0; int m = 0; if ((t == swarm::F_PING || t == swarm::F_ACK) && b.size() >= HDR + 5) { m = (uint8_t) b[HDR + 4]; at = HDR + 5; } else if (t == swarm::F_EVENTS && b.size() >= HDR + 1) { m = (uint8_t) b[HDR]; at = HDR + 1; }
        const int base = t == swarm::F_EVENTS ? 0x100 : 0x200;
        for (int i = 0; i < m && at < b.size(); i++) { const uint8_t k = (uint8_t) b[at]; const size_t n = swarm::ev_size(k); if (!n || at + n > b.size()) break;
            const bool refutes = k == swarm::E_ALIVE && b.compare(at + 46, 32, std::string(32, '\0')) != 0; A.fb[base + (refutes ? 5 : (int) k)] += (double) n; at += n; }
    }
    void trace(const void * p, size_t n) { crypto_blake2b_update(&tr, (const uint8_t *) p, n); }
    void trace_i(int64_t v) { trace(&v, sizeof v); }
    std::string trace_hex() { crypto_blake2b_ctx c = tr; uint8_t h[32]; crypto_blake2b_final(&c, h); char s[33]; for (int i = 0; i < 16; i++) snprintf(s + 2 * i, 3, "%02x", h[i]); return s; }
    void keep_close(int a, int b, const Ses & s) {
        const double dur = std::max<int64_t>(0, now - std::max(s.opened, s.ready)) / 1e6, kb = o.keep_s > 0 ? KEEP_B * dur / o.keep_s : 0;
        dev[a].sent += kb; dev[a].recv += kb; dev[b].sent += kb; dev[b].recv += kb; dev[a].fb[0x301] += kb; dev[b].fb[0x301] += kb;   // (v27: frame_bytes)
    }
    std::string addr_of(int i) const { return std::to_string(dev[(size_t) vn[(size_t) i].dev].asn) + "|" + vn[(size_t) i].key; }   // v2: a node's address as the DHT and raw datagrams name it
    void pre_session(int da, int db) {   // v2: a session that stands already (a link partner's: WH1), opened before the case's clock matters
        const uint64_t k = pk(da, db); if (ses.count(k)) { ses[k].standing = true; return; } Ses s; s.opened = now; s.ready = now; s.last = now; s.standing = true; s.relayed = dev[(size_t) da].cls == STRICT || dev[(size_t) db].cls == STRICT; s.id = ++ses_ctr;
        ses[k] = s; dev[(size_t) da].peers.insert(db); dev[(size_t) db].peers.insert(da);
        dev[(size_t) da].peers_max = std::max(dev[(size_t) da].peers_max, dev[(size_t) da].peers.size()); dev[(size_t) db].peers_max = std::max(dev[(size_t) db].peers_max, dev[(size_t) db].peers.size());
    }
    void send_raw(int from, const DirOut & m) {   // v2: a Q or its answer, outside the sessions: to an open device, or along a router's answer path (30 s)
        const size_t bar = m.to_key.find('|'); if (bar == std::string::npos) return;
        auto it = by_key.find(m.to_key.substr(bar + 1)); if (it == by_key.end()) return;
        const int to = it->second, da = vn[(size_t) from].dev, db = vn[(size_t) to].dev; Dev & A = dev[(size_t) da]; Dev & B = dev[(size_t) db];
        if (on_raw_fate) { auto pin0 = B.raw_to.find(da); on_raw_fate(from, to, m.bytes.size() == dirmeet::Q_SIZE, da == db ? "same" : crosses(da, db) ? "x" : !B.online ? "off" : (B.cls != OPEN && (pin0 == B.raw_to.end() || now - pin0->second > 30000000)) ? "router" : "sent"); }   // v48g (read only; --loss not drawn here)
        const size_t sz = OVH + (m.bytes.size() == dirmeet::Q_SIZE ? m.bytes.size() : m.bytes.size() == dialback::B_SIZE ? m.bytes.size() : (size_t) 48 + CARD_WIRE_B);   // an answer carries a card: counted as one (v8: a 'B' its 21 bytes)
        A.sent += sz; A.fb[0x302] += (double) sz; A.raw_to[db] = now; A.ever.insert(db); appears_as[{ to, from }] = m.to_key;
        auto as = appears_as.find({ from, to }); const std::string src = as != appears_as.end() ? as->second : addr_of(from);
        std::string ev; ev.push_back((char) src.size()); ev += src; ev += m.bytes;
        if (da == db) { push(now + 1, E_RAW, from, to, ev); return; }
        if (down(da)) { n_down++; return; }   // v49a+922 (round 922): its line down (a NAMED TEST SWITCH, RB3)
        if (crosses(da, db)) { n_part++; return; }
        if (!B.online) { n_gone++; return; }
        auto pin = B.raw_to.find(da);
        if (B.cls != OPEN && (pin == B.raw_to.end() || now - pin->second > 30000000)) { n_raw_blocked++; return; }   // its router drops what it did not ask for
        if (o.loss > 0 && rng.u() < o.loss) { n_lost++; return; }
        push(now + (int64_t) (oneway(da, db) * rng.range(0.9, 1.1)), E_RAW, from, to, ev);
    }
    void send(int from, const DirOut & m) {
        if (m.raw) { send_raw(from, m); return; }
        if (m.to_key == DHT_KEY) { dht_req(from, m.bytes); return; }
        auto it = by_key.find(m.to_key); if (it == by_key.end()) return;
        int to = it->second;
        { auto mk = multi.find(m.to_key); if (mk != multi.end() && m.bytes.size() >= HDR) for (int j : mk->second) if (vn[(size_t) j].p->swarm_sid() == m.bytes.substr(1, 8)) { to = j; break; } }   // v4: by the frame's swarm id
        const int da = vn[from].dev, db = vn[to].dev; Dev & A = dev[da]; Dev & B = dev[db];
        if (da == db) { push(now + 1, E_DELIVER, from, to, m.bytes); return; }   // two blocks of one device
        A.sent += wire(m.bytes); fb_count(A, m.bytes);   // (v27: frame_bytes)
        if (down(da)) { n_down++; return; }   // v49a+922 (round 922): its line down (a NAMED TEST SWITCH, RB3)
        if (crosses(da, db)) { n_part++; return; }
        const uint64_t k = pk(da, db); auto s = ses.find(k);
        if (s == ses.end()) {
            if (!B.online) { n_gone++; return; }   // a dial to a device that is gone: nothing answers
            if (down(db)) { n_down++; return; }   // v49a+922: a dial to a device whose line is down: nothing answers
            if (A.head) n_ses_head++;   // v49a+922 (read only)
            Ses ns; ns.opened = now; ns.last = now; ns.id = ++ses_ctr; const int64_t ow = oneway(da, db);
            if (A.cls == OPEN || B.cls == OPEN) ns.ready = now + 2 * ow;
            else if (A.cls == CONE && B.cls == CONE) ns.ready = now + 6 * ow;
            else { ns.relayed = true; ns.ready = now + (int64_t) (rng.range(1.0, 20.0) * 1e6); }
            s = ses.emplace(k, ns).first; A.sent += HANDSHAKE_B; A.recv += HANDSHAKE_B; B.sent += HANDSHAKE_B; B.recv += HANDSHAKE_B; A.fb[0x300] += HANDSHAKE_B; B.fb[0x300] += HANDSHAKE_B;
            A.peers.insert(db); B.peers.insert(da); A.peers_max = std::max(A.peers_max, A.peers.size()); B.peers_max = std::max(B.peers_max, B.peers.size());
            A.ever.insert(db); B.ever.insert(da);   // v8
            if (on_open) on_open(da, db, s->second.ready);   // v12 (decision 150): a session's opening, for D-01's cone and strict joiners
        }
        s->second.last = now;   // v5: a datagram on it (lost or not, it was sent)
        if (o.loss > 0 && rng.u() < o.loss) { n_lost++; return; }
        int64_t d = (int64_t) (oneway(da, db) * rng.range(0.9, 1.1)); if (s->second.relayed) d += detour(da, db);
        if (B.slow) d += 2000000;   // v3: a slow member handles what it receives 2 s late
        push(std::max(now, s->second.ready) + d, E_DELIVER, from, to, m.bytes, s->second.ready > now ? s->second.id : 0);   // (v14, 11.2: a message that waits for its session carries it: dropped if it closed before it was up)
    }
    void dht_req(int from, const std::string & b) {   // v2: 'G' / 'P' point (20); the answer 'g' point (20) | n (u16) | n x (length (u8) | address)
        if (o.quiet_share > 0 && !b.empty() && b[0] == 'P' && vn[(size_t) from].quiet) n_quiet_ann++;   // v50f (round 974; read only: a count, with the case's DHT on or off)
        if (!dht_on || b.size() < 21) { if (on_dht && !b.empty()) on_dht(from, b, dht_on, nullptr); return; }   // (v48g: read only)
        if (down(vn[(size_t) from].dev)) { n_down++; return; }   // v49a+922 (round 922): its line down
        const std::string point = b.substr(1, 20); const uint64_t T = be64(point); int64_t cost = 0;
        if (b[0] == 'G') {
            const std::vector<std::string> peers = dht.get_peers(T, now, rng, cost, vn[(size_t) from].dev);
            if (on_dht) on_dht(from, b, true, &peers);   // (v48g: read only)
            std::string a = "g"; a += point; put_u(a, peers.size(), 2); for (auto & k : peers) { a.push_back((char) k.size()); a += k; }
            push(now + cost, E_DHT, -1, from, a);
        } else if (b[0] == 'P') { if (on_dht) on_dht(from, b, true, nullptr); push(now + 1, E_DHT, from, -1, b); }
    }
    void drain(int i, int from = -1, char kind = 0) {
        std::vector<DirOut> outs = vn[i].p->outbox();
        if ((uint8_t) kind == view::F_OBSERVE && on_q) { int others = 0; for (auto & m : outs) if (from < 0 || m.to_key != vn[from].key) others++; on_q(i, from, others); }
        for (auto & m : outs) { if (on_out) on_out(i, m); send(i, m); }
        for (auto & e : vn[i].p->events()) { trace_i(now); trace_i(i); trace_i(e.kind); trace(e.key.data(), e.key.size()); if (on_ev) on_ev(i, e); }
    }
    std::map<int, std::vector<double>> crash_t;   // v7 (03.9): a device's crashes (offline without a goodbye): the oracle's "DEAD twice in an hour"
    void go_off(int d, bool goodbye) {
        if (!dev[d].online) return;
        if (on_off) on_off(d, goodbye);   // (v48g: read only, before the goodbye)
        if (!goodbye) crash_t[d].push_back(ts());
        if (goodbye) for (int i : dev[d].nodes) { vn[i].p->leave(ts()); drain(i); }
        dev[d].online = false; dev[d].online_us += now - dev[d].t_on; dev[d].t_off = now;
        for (int p : dev[d].peers) { auto s = ses.find(pk(d, p)); if (s != ses.end()) { keep_close(d, p, s->second); ses.erase(s); } dev[p].peers.erase(d); }
        dev[d].peers.clear();
    }
    void go_on(int d, bool publish = true) {
        if (dev[d].online) return; dev[d].online = true; dev[d].t_on = now;
        if (on_on) on_on(d);   // (v48g: read only, before the restart)
        for (int i : dev[d].nodes) { vn[i].p->restart(ts()); if (publish && vn[i].p->conf().member) { vn[i].p->publish(ts()); vn[i].t_pub = ts(); } drain(i); push(now + 1 + (int64_t) (rng.u() * o.tick_s * 1e6), E_TICK, i, -1); }   // v3: back online is a restart
    }
    void publish(int i) { if (!dev[vn[i].dev].online) return; vn[i].p->publish(ts()); vn[i].t_pub = ts(); drain(i); }
    bool run_until(double t_end_s) {
        const int64_t t_end = (int64_t) (t_end_s * 1e6);
        while (!heap.empty() && heap.front().t <= t_end) {
            std::pop_heap(heap.begin(), heap.end(), EvLater()); Ev e = std::move(heap.back()); heap.pop_back(); now = e.t; n_events++;
            if (heap.size() > o.max_inflight) { guard = true; fprintf(stderr, "dir-emu: the memory guard: %zu events in flight: the case stops\n", heap.size()); return false; }
            if (e.type == E_ACT) { acts[e.a](); continue; }   // (v14: before the sweep: an act never moves it, so a case's checks change nothing in the world)
            if (now >= t_sweep) { t_sweep = now + 5000000; sweep(); }   // v5: a session idle 30 s closes
            if (e.type == E_TICK) { const int i = e.a; Dev & D = dev[(size_t) vn[(size_t) i].dev]; if (!D.online) continue;
                if (D.sleep_until > now) { push(D.sleep_until, E_TICK, i, -1); continue; }   // v3: asleep (SW7): no tick until it wakes
                vn[i].p->on_tick(ts()); drain(i); if (on_tick_done) on_tick_done(i); push(now + (int64_t) (o.tick_s * 1e6), E_TICK, i, -1); continue; }   // (v49a+922: on_tick_done, read only)
            if (e.type == E_DHT) {
                if (e.b >= 0) { if (!dev[vn[e.b].dev].online) continue; if (down(vn[(size_t) e.b].dev)) { n_down++; continue; } trace_i(now); trace_i(e.b); trace(e.bytes.data(), e.bytes.size()); vn[e.b].p->on_message({ ts(), DHT_KEY, e.bytes }); drain(e.b); }
                else if (e.a >= 0 && dev[vn[e.a].dev].online) { int64_t cost = 0; dht.announce(addr_of(e.a), be64(e.bytes.substr(1, 20)), now, rng, cost, vn[(size_t) e.a].dev); }
                continue;
            }
            if (e.type == E_RAW) {   // v2: a raw datagram (the address it came from, then its bytes)
                const int to = e.b; Dev & B = dev[(size_t) vn[(size_t) to].dev]; if (!B.online || B.sleep_until > now) { n_gone++; continue; }
                if (B.down_until > now && vn[(size_t) e.a].dev != vn[(size_t) to].dev) { n_down++; continue; }   // v49a+922: its line down
                const size_t sl = (uint8_t) e.bytes[0]; const std::string src = e.bytes.substr(1, sl), body = e.bytes.substr(1 + sl);
                B.recv += OVH + (body.size() == dirmeet::Q_SIZE ? body.size() : body.size() == dialback::B_SIZE ? body.size() : (size_t) 48 + CARD_WIRE_B); n_raw++;
                trace_i(now); trace_i(e.a); trace_i(to); trace(body.data(), body.size());
                vn[(size_t) to].p->on_message({ ts(), src, body, true }); drain(to);
                continue;
            }
            const int to = e.b; Dev & B = dev[vn[to].dev];
            if (!B.online || B.sleep_until > now) { n_gone++; continue; }   // (v3: asleep: lost)
            if (B.down_until > now && vn[(size_t) e.a].dev != vn[(size_t) to].dev) { n_down++; continue; }   // v49a+922 (round 922): its line down (a NAMED TEST SWITCH, RB3)
            if (e.sid) { auto ws = ses.find(pk(vn[(size_t) e.a].dev, vn[(size_t) to].dev)); if (ws == ses.end() || ws->second.id != e.sid) { n_wait_dropped++; continue; } }   // v14 (11.2, d3): it waited for a session that closed before it was up (its sender or receiver went offline): it never left
            B.recv += wire(e.bytes); n_deliver++; trace_i(now); trace_i(e.a); trace_i(to); trace(e.bytes.data(), e.bytes.size());
            vn[to].p->on_message({ ts(), vn[e.a].key, e.bytes }); drain(to, e.a, e.bytes.empty() ? 0 : e.bytes[0]);
            if (on_in) on_in(to, e.a, e.bytes);   // v49a+922 (round 922, read only)
        }
        now = std::max(now, t_end); return true;
    }
    void sweep() {   // v5 (11.2): a session with no datagram for 30 s closes (02.15's short contact), a standing one never
        for (auto it = ses.begin(); it != ses.end();) {
            if (it->second.standing || now - it->second.last <= 30000000) { ++it; continue; }
            const int a = (int) (it->first >> 32), b = (int) (it->first & 0xFFFFFFFF); keep_close(a, b, it->second); dev[(size_t) a].peers.erase(b); dev[(size_t) b].peers.erase(a); n_idle_closed++; it = ses.erase(it);
        }
    }
    void finish() {   // the sessions' KEEPs and the online time, summed at the end
        for (auto & kv : ses) keep_close((int) (kv.first >> 32), (int) (kv.first & 0xFFFFFFFF), kv.second);
        ses.clear(); for (auto & d : dev) if (d.online) { d.online_us += now - d.t_on; d.t_on = now; }
    }
};

// ---------------------------------------------------------------- building a world
struct HostileSw { std::string kind; double share = 0; int x = 0; };
static HostileSw parse_hostile(const std::string & s) {
    HostileSw h; if (s.empty()) return h; std::vector<std::string> p; size_t a = 0;
    while (true) { size_t b = s.find(':', a); p.push_back(s.substr(a, b == std::string::npos ? std::string::npos : b - a)); if (b == std::string::npos) break; a = b + 1; }
    h.kind = p[0]; if (h.kind == "announce-flood" && p.size() >= 3) { h.x = atoi(p[1].c_str()); h.share = atof(p[2].c_str()); } else if (p.size() >= 2) h.share = atof(p[1].c_str());
    return h;
}
static void set_switch(Hostile & h, const std::string & k) {
    if (k == "mute") h.mute = true; else if (k == "old-cards") h.old_cards = true; else if (k == "hide") h.hide = true; else if (k == "twice") h.twice = true;
    else if (k == "join-flood") h.join_flood = true; else if (k == "liar-suspect") h.liar_suspect = true; else if (k == "fake-swarm") h.fake_swarm = true;
    else if (k == "day-join") h.day_join = true;   // v9.5o (directory-spec 5a.2)
    else if (k == "other-block") h.other_block = true;   // v9.5o (directory-spec 5b.2)
}
struct World { std::vector<int> members, heads, pool; std::vector<int> flappers; };
// S members of one block online (each publishing at a time drawn in [0, 10 s)), `pool` more offline, H heads (each its
// own device, three sources), contacts: 8 of the block's members a member (its cache), the hostile switch applied to
// a share of the members.
static World make_swarm(Emu & E, uint16_t block, int S, int pool, int H, const HostileSw & hs, int cls_members = -1, double reissue = 1800, int head_contacts = 3) {   // (v14: head_contacts, HV1's 8)
    World w; const int total = S + pool;
    for (int j = 0; j < total; j++) {
        const int d = E.add_dev(cls_members); NodeConf c; c.block = block; c.reissue_s = reissue; c.reachable = E.dev[d].cls == OPEN;
        if (E.o.slow > 0 && E.rng.u() < E.o.slow) E.dev[d].slow = true;   // v3: Lifeguard's slow members (SW2)
        const bool bad = !hs.kind.empty() && hs.kind != "announce-flood" && E.rng.u() < hs.share;
        if (bad) set_switch(c.h, hs.kind);
        const int i = E.add_node(d, c); if (bad && hs.kind == "flap") w.flappers.push_back(d);
        (j < S ? w.members : w.pool).push_back(i);
    }
    std::vector<int> all = w.members; all.insert(all.end(), w.pool.begin(), w.pool.end());
    // v18 (round 341's helper; directory-spec 5a.11 (2)): a member's cache is the protocol's, reachable members first (its first 8:
    // as written by a member that held its swarm's cards at its last run): drawn among the swarm's reachable devices (members and
    // pool) when the world has 8 of them, else among all as before; the same draws, each contact with its flag (the 4 a network
    // of the cache not modelled in the draw: named)
    std::vector<int> reach_all; for (int i : all) if (E.dev[(size_t) E.vn[(size_t) i].dev].cls == OPEN) reach_all.push_back(i);
    const std::vector<int> & cfrom = reach_all.size() >= 8 ? reach_all : all;
    for (int i : all) for (int k = 0; k < 8; k++) { const int j = cfrom[E.rng.below(cfrom.size())]; E.vn[i].p->contact(E.vn[(size_t) j].key, E.dev[(size_t) E.vn[(size_t) j].dev].cls == OPEN); }
    for (int i : w.pool) E.go_off(E.vn[i].dev, false);
    for (int i : w.members) { const double t = E.rng.range(0.0, 10.0); E.at(t, [&E, i] { E.publish(i); }); }
    for (int h = 0; h < H; h++) {
        const int d = E.add_dev(-1); NodeConf c; c.block = block; c.member = false; const int i = E.add_node(d, c, true);
        for (int k = 0; k < head_contacts; k++) E.vn[i].p->contact(E.vn[w.members[E.rng.below(w.members.size())]].key);
        E.at(12.0 + 0.01 * h, [&E, i, block] { E.vn[i].p->want(E.ts(), block, 3); E.drain(i); });
        w.heads.push_back(i);
    }
    for (int d : w.flappers) for (double t = 30; t < 36000; t += 60) { E.at(t, [&E, d] { E.go_off(d, false); }); E.at(t + 30, [&E, d] { E.go_on(d); }); }
    return w;
}
static bool truth_has(Emu & E, int i, double t, double grace) {   // an honest member online, its card out >= grace s ago
    const VN & v = E.vn[i]; return !v.hostile && E.dev[v.dev].online && v.t_pub >= 0 && v.t_pub <= t - grace;
}
static bool truth_gone(Emu & E, int i, double t, double grace) {   // offline for >= grace s
    const Dev & d = E.dev[E.vn[i].dev]; return !d.online && d.t_off >= 0 && d.t_off / 1e6 <= t - grace;
}
// v13 (decision 152; directory-spec 11.3 and 12.5): D-06's and P44's oracle. `on`: a device that came online during the
// case -> (when it came online, when its first session to a swarm member's device was up, -1 none yet; an open one: its
// card's time); it counts from that session, at most 60 s after it came online (D-01's v12 limit)
struct Ref152 { std::map<int, std::pair<double, double>> on; };
// v5 (03.8, 11.3): the oracle's ranked set for a head at t: 5c's TOP rule over the truth (every online member whose card is
// out >= grace s, hostile ones included: they take places), the 16 nearest a salt by XOR with the caps, over the three salts;
// v13 (decision 152, `r152` given: D-06 and P44): a salt's TOP once for each current source of the head serving it, with that
// source's own `last` (12.5), their union; a joiner from its first session up
static std::set<int> oracle(Emu & E, int head, const std::vector<int> & cand, double t, double grace, int grp = -1, const Ref152 * r152 = nullptr) {
    std::vector<view::Cand> c; std::map<std::string, int> idx;
    for (int i : cand) { const VN & v = E.vn[(size_t) i]; if (!E.dev[(size_t) v.dev].online || v.t_pub < 0 || v.t_pub > t - grace) continue; if (grp >= 0 && E.dev[(size_t) v.dev].group != grp) continue;
        if (r152) { auto u = r152->on.find(v.dev); if (u != r152->on.end() && std::min(u->second.second >= 0 ? u->second.second : 1e18, u->second.first + 60.0) > t - grace) continue; }   // v13 (decision 152): a joiner from its first session up
        view::Cand x; x.key = v.key; x.k32 = dirmeet::key32(v.key); x.net = std::to_string(E.dev[(size_t) v.dev].asn); x.young = v.p->young_of(v.key);
        if (!r152) { auto ct = E.crash_t.find(v.dev); if (ct != E.crash_t.end()) { int n = 0; double last2 = -1e18; for (double c0 : ct->second) if (c0 <= t - grace && c0 > t - 3600 - grace) { n++; last2 = c0; } x.last = n >= 2 && last2 > t - 3600; } }   // v7 (03.9): DEAD twice in an hour goes last
        c.push_back(x); idx[v.key] = i; }
    std::set<int> out; std::string h32 = E.vn[(size_t) head].key; h32.resize(32, '\0'); const uint32_t hr = (uint32_t) ((NodeConf().unix0 + t) / 3600.0);
    if (!r152) { for (int s = 0; s < 3; s++) for (auto & k : view::top_of(view::top_target(h32, hr, s), c, 16, 2, 1)) out.insert(idx[k]); return out; }
    const std::vector<std::string> src = E.vn[(size_t) head].p->sources();   // v13 (decision 152): source j serves salts j and j + 1
    for (int s = 0; s < 3; s++) { const std::string tg = view::top_target(h32, hr, s); bool any = false;
        for (int j = 0; j < 3 && j < (int) src.size(); j++) { if (src[(size_t) j].empty() || (j != s && (j + 1) % 3 != s)) continue; auto b = E.by_key.find(src[(size_t) j]); if (b == E.by_key.end()) continue;
            any = true; const DirNode & SN = *E.vn[(size_t) b->second].p; std::vector<view::Cand> cs = c; for (auto & x : cs) x.last = SN.marked_last(x.key, t);
            for (auto & k : view::top_of(tg, cs, 16, 2, 1)) out.insert(idx[k]); }
        if (!any) for (auto & k : view::top_of(tg, c, 16, 2, 1)) out.insert(idx[k]); }   // (no current source of that salt: no record to read, none last: named)
    return out;
}
// a head's view right at time t (D-06's rule, 03.8's way): no honest member gone >= 5 s in its ranked set, and every honest
// member of the oracle's set in it (latest: at its newest sequence 5 s old); `grp` >= 0: only that partition group's members
// v36 (round 706, P44 reported only; a NAMED TEST READ): why a head's view is wrong at a check, view_right's own reading counted:
// out[0] its side's members gone >= 5 s still ranked, out[1] demanded members absent from its view, out[2] demanded but not ranked
static FILE * g_gone_log = nullptr;   // v43b (round 726): --gone-log's file (a test read)
static FILE * g_absent_log = nullptr;   // v46c (round 809): --absent-log's file (a test read)
static void gone_trace(Emu & E, int head, int i, double t, int * gt) {   // v43b (round 726): a member ranked while gone 5 s, traced at its head
    DirNode & H = *E.vn[(size_t) head].p; const std::string & ki = E.vn[(size_t) i].key; const int hs = H.swarm().state_of(ki); bool ls = false, none = true; std::string ss;
    for (auto & sk : H.sources()) { if (sk.empty()) continue; auto b = E.by_key.find(sk); if (b == E.by_key.end()) continue; const VN & sv = E.vn[(size_t) b->second];
        for (auto & o : sv.p->server().observers_of(ki)) if (o == E.vn[(size_t) head].key) ls = true;
        if (!E.dev[(size_t) sv.dev].online) { ss += "off "; continue; } const int st = sv.p->swarm().state_of(ki); if (st == swarm::M_ALIVE || st == swarm::M_SUSPECT) none = false; ss += std::to_string(st) + " "; }
    const int dv = E.vn[(size_t) i].dev; const Dev & d = E.dev[(size_t) dv]; const double gone = t - d.t_off / 1e6;
    auto ct = E.crash_t.find(dv); const bool crash = ct != E.crash_t.end() && !ct->second.empty() && std::fabs(ct->second.back() - d.t_off / 1e6) < 1e-6;
    if (hs == swarm::M_ALIVE) gt[0]++; else if (hs == swarm::M_SUSPECT) gt[1]++; else if (hs == swarm::M_DEAD || hs == swarm::M_LEFT) gt[2]++; else gt[3]++;
    if (ls) gt[4]++; if (none) gt[5]++; if (gone >= 20) gt[6]++; if (!crash) gt[7]++;
    if (g_gone_log) fprintf(g_gone_log, "t=%.0f head=%d member=%d gone=%.1f head_state=%d listed=%d sources=[%s] group_h=%d group_m=%d %s\n", t, head, i, gone, hs, ls ? 1 : 0, ss.c_str(), E.dev[(size_t) E.vn[(size_t) head].dev].group, d.group, crash ? "crash" : "goodbye");
}
// v48d (round 823; NAMED TEST READS, nothing in the world changes; tests owed 291, 299, 306, 308). --uh-log OUT: each key that
// 5c.15 takes out of a head's P and gives back (polled each second on a COPY of the head's Observer: ranked_all() less ranked(),
// so that no cache of the head itself moves), and at each check the keys still out, their device online or not, demanded or
// not. --head-trace OUT: at each D-06 and P44 check a line for each member gone and ranked, absent from the head's store, or
// held and unranked: the head's record of it and its incarnation, the member's own, whether the head still wants the member's
// card (a card kept apart is not wanted), its measure, the TOPs that named the member to the head (the last, the first after
// 900 s), the head's GRAFTs for it after 900 s, the head's last card event of it, each source's record, listing and card.
// --top-trace OUT: for each absent member each source's TOP for the head rebuilt from the source's own candidates, per salt the
// source serves: what cut it (in, far: 16 ahead, net: the network cap, young: the young cap, nocand: no card the source may
// list), its XOR rank among them, the keys ahead of it that the truth does not hold (offline, unpublished, across the cut), and
// the same walk over the candidates the truth holds. A head's view caps (view_n, view_net, view_young) are not read here: the
// measure (view_right) reads the head's store and P, never the 32 best.
static std::string fmt(const char * f, ...);
static FILE * g_uh_log = nullptr, * g_head_trace = nullptr, * g_top_trace = nullptr;
struct HTrace { std::map<std::string, int> kwi; std::set<int> heads; std::map<std::pair<int, int>, double> first900, last_top, last_graft; std::map<std::pair<int, int>, int> grafts900;
                std::map<std::pair<int, int>, std::string> card_ev; std::map<int, std::set<std::string>> uh_prev; std::map<std::pair<int, std::string>, double> uh_at; };
static HTrace g_ht;
static int idx_of(Emu & E, const std::string & k) { auto it = E.by_key.find(k); return it == E.by_key.end() ? -1 : it->second; }
static void uh_sets(Emu & E, int h, std::set<std::string> & A, std::set<std::string> & U) {   // on a copy: P's lists' keys held (A) and those 5c.15 holds out (U)
    view::Observer c = E.vn[(size_t) h].p->observer(); const std::vector<std::string> a = c.ranked_all(), r = c.ranked(); const std::set<std::string> rs(r.begin(), r.end());
    A.clear(); U.clear(); for (auto & k : a) { A.insert(k); if (!rs.count(k)) U.insert(k); }
}
static void uh_line(Emu & E, const char * what, int h, int i, double t, const char * how) {
    const VN & m = E.vn[(size_t) i]; const Dev & d = E.dev[(size_t) m.dev]; DirNode & H = *E.vn[(size_t) h].p; auto hc = H.view().find(m.key); view::Observer & ob = H.observer();
    const double ma = ob.measured_at(m.key);
    fprintf(g_uh_log, "%s t=%.0f head=%d member=%d how=%s online=%d t_off=%.1f t_pub=%.1f own_issued=%.1f h_card_issued=%.1f rtt=%.3f meas_at=%.1f n_unheard=%llu n_reheard=%llu n_doubt=%llu\n", what, t, h, i, how,
            d.online ? 1 : 0, d.online ? -1.0 : d.t_off / 1e6, m.t_pub, m.p->own_issued(), hc == H.view().end() ? -1.0 : hc->second.issued, ob.rtt(m.key), ma < -1e17 ? -1.0 : ma,
            (unsigned long long) ob.n_unheard, (unsigned long long) ob.n_reheard, (unsigned long long) ob.n_uh_doubt);
}
static unsigned long long g_rr_n = 0, g_rr_sum = 0;   // v49a (round 907): --rank-read's reads, and a sum of what they gave
static void rank_read_poll(Emu & E, const std::vector<int> & heads) {   // each second, every head through the read path (5c.18 rule 2): nothing of the world may change (DIR-I108 (2))
    for (int h : heads) { auto & H = *E.vn[(size_t) h].p; const auto P = H.ranked(); const auto hv = H.head_view(); const std::string st = H.stat();
        const auto A = H.observer().ranked_all(); const auto V = H.observer().view(); g_rr_n++; g_rr_sum += P.size() + hv.size() + st.size() + A.size() + V.size(); }
}
static void uh_poll(Emu & E, const std::vector<int> & heads) {   // each second: the keys that left P by 5c.15 (OUT) and came back (BACK: heard again, or out of the lists)
    const double t = E.ts();
    for (int h : heads) { std::set<std::string> A, U; uh_sets(E, h, A, U); std::set<std::string> & P = g_ht.uh_prev[h];
        for (auto & k : U) if (!P.count(k)) { const int i = idx_of(E, k); g_ht.uh_at[{ h, k }] = t; if (i >= 0) uh_line(E, "OUT", h, i, t, "aged"); }
        for (auto & k : P) if (!U.count(k)) { const int i = idx_of(E, k); g_ht.uh_at.erase(std::make_pair(h, k)); if (i >= 0) uh_line(E, "BACK", h, i, t, A.count(k) ? "reheard" : "left_lists"); }
        P = U; }
}
static void uh_check(Emu & E, int h, double t, const std::set<int> & need, const int wy[3]) {   // at a check: each key held out, demanded or not
    std::set<std::string> A, U; uh_sets(E, h, A, U); const bool wrong = wy[0] || wy[1] || wy[2];
    for (auto & k : U) { const int i = idx_of(E, k); if (i < 0) continue; const VN & m = E.vn[(size_t) i]; const Dev & d = E.dev[(size_t) m.dev]; auto ua = g_ht.uh_at.find({ h, k });
        fprintf(g_uh_log, "CHK t=%.0f head=%d member=%d online=%d gone_s=%.1f demanded=%d out_since=%.0f t_pub=%.1f check_wrong=%d why=[%d,%d,%d]\n", t, h, i, d.online ? 1 : 0, d.online ? 0.0 : t - d.t_off / 1e6,
                need.count(i) ? 1 : 0, ua == g_ht.uh_at.end() ? -1.0 : ua->second, m.t_pub, wrong ? 1 : 0, wy[0], wy[1], wy[2]); }
}
static void ht_out(Emu & E, int i, const DirOut & m) {   // the TOPs to a head (the keys they name) and a head's GRAFTs (the key asked)
    if (m.raw || m.bytes.size() < 9) return; const uint8_t ty = (uint8_t) m.bytes[0]; const double t = E.ts();
    if (ty == view::F_TOP) { const int j = idx_of(E, m.to_key); if (j < 0 || !g_ht.heads.count(j) || m.bytes.size() < 31) return; const size_t n = (uint8_t) m.bytes[30]; if (m.bytes.size() != 31 + 40 * n) return;
        for (size_t q = 0; q < n; q++) { auto x = g_ht.kwi.find(m.bytes.substr(31 + 40 * q, 32)); if (x == g_ht.kwi.end()) continue; const std::pair<int, int> hk(j, x->second);
            g_ht.last_top[hk] = t; if (t >= 900 && !g_ht.first900.count(hk)) g_ht.first900[hk] = t; } }
    else if (ty == spread::F_GRAFT && g_ht.heads.count(i) && m.bytes.size() >= 49) { auto x = g_ht.kwi.find(m.bytes.substr(9, 32)); if (x == g_ht.kwi.end()) return; const std::pair<int, int> hk(i, x->second);
        g_ht.last_graft[hk] = t; if (t >= 900) g_ht.grafts900[hk]++; }
}
static void ht_ev(Emu & E, int i, const DirEvent & e) {   // a head's last card event of each key
    if (!g_ht.heads.count(i)) return; const char * k = e.kind == EV_CARD_NEW ? "new" : e.kind == EV_CARD_GONE ? "gone" : e.kind == EV_LAPSED ? "lapsed" : e.kind == EV_CARD_UPD ? "upd" : nullptr; if (!k) return;
    const int x = idx_of(E, e.key); if (x < 0) return; std::string tx; for (char c : e.text) tx.push_back(c == ' ' ? '_' : c);
    g_ht.card_ev[{ i, x }] = fmt("%s(%s)@%.1f", k, tx.c_str(), e.t);
}
static void head_line(Emu & E, int head, int i, double t, const char * kind) {
    DirNode & H = *E.vn[(size_t) head].p; const VN & m = E.vn[(size_t) i]; const std::string & ki = m.key; const std::pair<int, int> hk(head, i);
    auto get = [&hk](const std::map<std::pair<int, int>, double> & mp) { auto it = mp.find(hk); return it == mp.end() ? -1.0 : it->second; };
    auto gr = g_ht.grafts900.find(hk); auto ce = g_ht.card_ev.find(hk); auto hc = H.view().find(ki); view::Observer & ob = H.observer(); const double ma = ob.measured_at(ki);
    std::set<std::string> A, U; uh_sets(E, head, A, U); const double evt = H.swarm().state_ev_t(ki);
    std::string ss; for (auto & sk : H.sources()) { if (sk.empty()) { ss += "- "; continue; } const int si = idx_of(E, sk); if (si < 0) { ss += "? "; continue; } const VN & sv = E.vn[(size_t) si];
        if (!E.dev[(size_t) sv.dev].online) { ss += "off "; continue; } bool ls = false; for (auto & o : sv.p->server().observers_of(ki)) if (o == E.vn[(size_t) head].key) ls = true;
        auto sc = sv.p->view().find(ki); ss += fmt("%d/%u/%d/%lld ", sv.p->swarm().state_of(ki), (unsigned) sv.p->swarm().inc_of(ki), ls ? 1 : 0, sc == sv.p->view().end() ? -1LL : (long long) sc->second.seq); }
    if (!ss.empty()) ss.pop_back();
    fprintf(g_head_trace, "%s t=%.0f head=%d member=%d group_h=%d group_m=%d online=%d t_pub=%.1f own_seq=%llu m_inc=%u h_state=%d h_inc=%u h_ev_t=%.1f h_card_seq=%lld want_now=%d want_next=%d in_lists=%d unheard=%d rtt=%.3f meas_at=%.1f last_top=%.1f first_top900=%.1f grafts900=%d last_graft=%.1f card_ev=%s src=[%s]\n",
            kind, t, head, i, E.dev[(size_t) E.vn[(size_t) head].dev].group, E.dev[(size_t) m.dev].group, E.dev[(size_t) m.dev].online ? 1 : 0, m.t_pub, (unsigned long long) m.p->own_seq(), (unsigned) m.p->swarm().inc(),
            H.swarm().state_of(ki), (unsigned) H.swarm().inc_of(ki), evt < -1e17 ? -1.0 : evt, hc == H.view().end() ? -1LL : (long long) hc->second.seq, H.wants_id(ki, m.p->own_seq()) ? 1 : 0, H.wants_id(ki, m.p->own_seq() + 1) ? 1 : 0,
            A.count(ki) ? 1 : 0, U.count(ki) ? 1 : 0, ob.rtt(ki), ma < -1e17 ? -1.0 : ma, get(g_ht.last_top), get(g_ht.first900), gr == g_ht.grafts900.end() ? 0 : gr->second, get(g_ht.last_graft),
            ce == g_ht.card_ev.end() ? "-" : ce->second.c_str(), ss.c_str());
}
static std::vector<view::Cand> src_cands(DirNode & SN, double t) {   // DirNode::cands() rebuilt from its public state (cands() is private): its own card (a member's, with room as
    // published) and its store's fresh cards with room of its block, each with its own last mark; the liars' filter not modelled (these reads run no hostile node)
    std::vector<view::Cand> v; const uint16_t b = SN.conf().block;
    if (SN.conf().member && SN.own_issued() >= 0) { view::Cand x; x.key = SN.conf().key; x.k32 = dirmeet::key32(x.key); x.net = SN.conf().net; x.young = SN.young_of ? SN.young_of(x.key) : false; v.push_back(x); }
    for (auto & kv : SN.view()) { const Card & c = kv.second; const bool mine = c.span > R_MAX ? false : c.span <= 1 ? c.block == b : (c.block <= b && (int) b < (int) c.block + (int) c.span);
        if (!mine || c.gone || !c.room || c.issued + c.life < t) continue;
        view::Cand x; x.key = kv.first; x.k32 = dirmeet::key32(kv.first); x.net = c.net; x.young = SN.young_of ? SN.young_of(kv.first) : false; x.last = SN.marked_last(kv.first, t); v.push_back(x); }
    return v;
}
static void top_line(Emu & E, int head, int i, double t, int grp) {
    DirNode & H = *E.vn[(size_t) head].p; const std::string & ki = E.vn[(size_t) i].key; std::string h32 = E.vn[(size_t) head].key; h32.resize(32, '\0'); const uint32_t hr = (uint32_t) ((NodeConf().unix0 + t) / 3600.0);
    auto truth = [&E, t, grp](const std::string & k) { const int x = idx_of(E, k); if (x < 0) return false; const VN & v = E.vn[(size_t) x]; const Dev & d = E.dev[(size_t) v.dev];
        return !v.hostile && d.online && v.t_pub >= 0 && v.t_pub <= t && (grp < 0 || d.group == grp); };
    std::string line = fmt("t=%.0f head=%d member=%d group_h=%d group_m=%d grp=%d", t, head, i, E.dev[(size_t) E.vn[(size_t) head].dev].group, E.dev[(size_t) E.vn[(size_t) i].dev].group, grp);
    const std::vector<std::string> src = H.sources();
    for (int j = 0; j < 3 && j < (int) src.size(); j++) { const std::string & sk = src[(size_t) j]; if (sk.empty()) { line += fmt(" s%d:-", j); continue; } const int si = idx_of(E, sk);
        if (si < 0 || !E.dev[(size_t) E.vn[(size_t) si].dev].online) { line += fmt(" s%d:off", j); continue; }
        DirNode & SN = *E.vn[(size_t) si].p; const std::vector<view::Cand> cs = src_cands(SN, t); bool ls = false; for (auto & o : SN.server().observers_of(ki)) if (o == E.vn[(size_t) head].key) ls = true;
        for (int s : { j, (j + 1) % 3 }) { const std::string tg = view::top_target(h32, hr, s);
            std::vector<view::Cand> c = cs; std::sort(c.begin(), c.end(), [&tg](const view::Cand & a, const view::Cand & b) { if (a.last != b.last) return !a.last; if (a.k32 == b.k32) return a.key < b.key; return dirmeet::xor_closer(tg, a.k32, b.k32); });
            auto walk = [&ki, &truth](const std::vector<view::Cand> & v, bool only_true, int & rank, int & untrue, bool & lastf) {   // top_of's own walk (16, 2 a network, 1 young a network), told why it stopped at ki
                std::vector<std::string> out; std::map<std::string, int> per, yper; const char * cut = "nocand"; rank = -1; untrue = 0; lastf = false; int pos = 0;
                for (auto & x : v) { if (only_true && x.key != ki && !truth(x.key)) continue;
                    if (x.key == ki) { rank = pos; lastf = x.last; cut = (int) out.size() >= 16 ? "far" : (!x.net.empty() && per[x.net] >= 2) ? "net" : (!x.net.empty() && x.young && yper[x.net] >= 1) ? "young" : "in"; break; }
                    pos++; if ((int) out.size() >= 16) continue;
                    if (!x.net.empty()) { if (per[x.net] >= 2) continue; if (x.young && yper[x.net] >= 1) continue; per[x.net]++; if (x.young) yper[x.net]++; }
                    out.push_back(x.key); if (!truth(x.key)) untrue++; }
                return cut; };
            int r1, u1, r2, u2; bool l1, l2; const char * c1 = walk(c, false, r1, u1, l1); const char * c2 = walk(c, true, r2, u2, l2);
            line += fmt(" s%d.%d:%s/%s r=%d/%zu u=%d L=%d last=%d st=%d", j, s, c1, c2, r1, c.size(), u1, ls ? 1 : 0, l1 ? 1 : 0, SN.swarm().state_of(ki)); } }
    fprintf(g_top_trace, "%s\n", line.c_str());
}
static void view_why(Emu & E, int head, double t, int grp, const std::set<int> & need, int out[3], int * cls = nullptr, int * tr = nullptr, int * gt = nullptr) {   // v39c (round 713): cls[5], the absent ones by class
    out[0] = out[1] = out[2] = 0;
    const auto P = E.vn[(size_t) head].p->ranked(); const std::set<std::string> Ps(P.begin(), P.end()); const auto & v = E.vn[(size_t) head].p->view();
    for (auto & k : P) { auto it = E.by_key.find(k); if (it == E.by_key.end()) continue; const int i = it->second; if (E.vn[(size_t) i].hostile) continue;
        if (grp >= 0 && E.dev[(size_t) E.vn[(size_t) i].dev].group != grp) continue; if (truth_gone(E, i, t, 5.0)) { out[0]++; if (gt) gone_trace(E, head, i, t, gt); if (g_head_trace) head_line(E, head, i, t, "gone"); } }   // (v43b: gt, traced; v48d: the head's side)
    for (int i : need) { if (E.vn[(size_t) i].hostile) continue; auto it = v.find(E.vn[(size_t) i].key);
        if (it == v.end()) { out[1]++; if (g_head_trace) head_line(E, head, i, t, "absent"); if (g_top_trace) top_line(E, head, i, t, grp);   // (v48d: read only)
            if (cls) { int na = 0, nd = 0, nc = 0; const std::string & ki = E.vn[(size_t) i].key;   // v39c: ALIVE at a source; else held gone by one; else unknown to all
                for (auto & sk : E.vn[(size_t) head].p->sources()) { if (sk.empty()) continue; auto b = E.by_key.find(sk); if (b == E.by_key.end()) continue; const int st = E.vn[(size_t) b->second].p->swarm().state_of(ki);
                    if (st == swarm::M_ALIVE) { na++; if (E.vn[(size_t) b->second].p->view().count(ki)) nc++; } else if (st != swarm::M_UNKNOWN) nd++; }
                cls[na ? 0 : nd ? 1 : 2]++; if (na) cls[nc ? 6 : 5]++; if (E.dev[(size_t) E.vn[(size_t) i].dev].group != E.dev[(size_t) E.vn[(size_t) head].dev].group) cls[3]++;   // (v40: [5] no card at a source holding it ALIVE, [6] the card there; v41b: [3] the other side's counted again, v40-v41 had it inside this comment)
                if (tr) { DirNode & H = *E.vn[(size_t) head].p; const int hs = H.swarm().state_of(ki); bool ls = false;   // v41b (round 719): traced at the head
                    for (auto & sk : H.sources()) { if (sk.empty()) continue; auto b = E.by_key.find(sk); if (b == E.by_key.end()) continue; for (auto & o : E.vn[(size_t) b->second].p->server().observers_of(ki)) if (o == E.vn[(size_t) head].key) ls = true; }
                    const bool hd = hs == swarm::M_DEAD || hs == swarm::M_LEFT, ap = !H.wants_id(ki, E.vn[(size_t) i].p->own_seq());
                    if (ls) tr[0]++; if (hd) tr[1]++; if (ap) tr[2]++; if (ls && hd && ap) tr[3]++; if (hs == swarm::M_ALIVE) tr[4]++; if (hs == swarm::M_UNKNOWN) tr[5]++;
                    if (g_absent_log) { int tk = 0; for (size_t m = 0; m < E.vn.size(); m++) { const VN & x = E.vn[m]; if ((int) m == i || x.hostile || !x.p || !E.dev[(size_t) x.dev].online) continue; if (x.p->swarm().holds_ticket(ki)) tk++; }   // v46c (round 809): read only
                        fprintf(g_absent_log, "t=%.0f head=%d member=%d group_h=%d group_m=%d online=%d t_pub=%.1f head_state=%d listed=%d alive_src=%d gone_src=%d card_at_alive_src=%d active=%zu tickets=%d\n", t, head, i, E.dev[(size_t) E.vn[(size_t) head].dev].group,
                                E.dev[(size_t) E.vn[(size_t) i].dev].group, E.dev[(size_t) E.vn[(size_t) i].dev].online ? 1 : 0, E.vn[(size_t) i].t_pub, hs, ls ? 1 : 0, na, nd, nc, E.vn[(size_t) i].p->swarm().active().size(), tk); } }
                if (E.vn[(size_t) i].t_pub >= 300 && E.vn[(size_t) i].t_pub < 900) cls[4]++; } }
        else if (!Ps.count(E.vn[(size_t) i].key)) { out[2]++; if (g_head_trace) head_line(E, head, i, t, "unranked"); } }   // (v48d: the head's side)
}
static bool view_right(Emu & E, int head, const std::vector<int> & cand, double t, int grp = -1, bool latest = false, const Ref152 * r152 = nullptr, const std::set<int> * need = nullptr) {   // (v13: r152, D-06's and P44's oracle; v14: need, the members it must hold, given: decision 154's intersected samples)
    const auto P = E.vn[(size_t) head].p->ranked(); const std::set<std::string> Ps(P.begin(), P.end()); const auto & v = E.vn[(size_t) head].p->view();
    for (auto & k : P) { auto it = E.by_key.find(k); if (it == E.by_key.end()) continue; const int i = it->second; if (E.vn[(size_t) i].hostile) continue;
        if (grp >= 0 && E.dev[(size_t) E.vn[(size_t) i].dev].group != grp) continue; if (truth_gone(E, i, t, 5.0)) return false; }
    for (int i : need ? *need : oracle(E, head, cand, t, 5.0, grp, r152)) {
        if (E.vn[(size_t) i].hostile) continue; auto it = v.find(E.vn[(size_t) i].key);
        if (it == v.end() || !Ps.count(E.vn[(size_t) i].key)) return false;
        if (latest && E.vn[(size_t) i].p->own_issued() <= t - 5.0 && it->second.seq < E.vn[(size_t) i].p->own_seq()) return false;
    }
    return true;
}
static std::string fmt(const char * f, ...) { va_list a, c; va_start(a, f); va_copy(c, a); const int n = vsnprintf(nullptr, 0, f, c); va_end(c); std::string s(n > 0 ? (size_t) n : 0, '\0'); if (n > 0) vsnprintf(&s[0], (size_t) n + 1, f, a); va_end(a); return s; }   // (v26: sized to its text; v25's 2,048-byte buffer cut v26's case line, round 369)
static double pct(std::vector<double> v, double p) { if (v.empty()) return -1; std::sort(v.begin(), v.end()); return v[std::min(v.size() - 1, (size_t) (p * (v.size() - 1) + 0.5))]; }

struct Res { bool pass = false; std::string rule, measures, note; std::string trace; uint64_t events = 0; bool guard = false; uint64_t wait_dropped = 0; std::string drops, records, swim, fbytes; std::string quiet, qcase; std::string recover; };   /* round 977 (5c.19): recover, the line's object only with --recover, --recover-parts or --rb4 */   // (v14: wait_dropped, 11.2; v19: drops; v23: records; v26: swim; v27: fbytes; v50f: quiet, the line's object with --quiet-share above 0, and qcase, a case's own part of it)
static Res done(Emu & E, Res r) { E.finish(); r.trace = E.trace_hex(); r.events = E.n_events; r.guard = E.guard; r.wait_dropped = E.n_wait_dropped; if (E.guard) { r.pass = false; r.note += " (stopped by the memory guard)"; }
    uint64_t sh = 0, sx = 0, oh = 0, ox = 0;   // v19 (11.2): the honest members' drops, as silent and by the asks, of honest and of hostile neighbours (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; for (auto & dr : v.p->drops()) { const bool hx = E.hostile_keys.count(dr.second) > 0; if (dr.first == 's') (hx ? sx : sh)++; else (hx ? ox : oh)++; } }
    r.drops = fmt("{\"silent_honest\": %llu, \"silent_hostile\": %llu, \"ask_honest\": %llu, \"ask_hostile\": %llu}", (unsigned long long) sh, (unsigned long long) sx, (unsigned long long) oh, (unsigned long long) ox);
    uint64_t ol = 0, bt = 0, ub = 0, bs = 0;   // v23 (11.2): the honest members' records of an earlier life ignored (5a.14), of a lower incarnation answered (5a.15) and left unanswered (5a.15 (2a)); v24: of those answered, the ones seen before (5a.15 (2b)) (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; ol += v.p->swarm().n_old_life; bt += v.p->swarm().n_beaten; ub += v.p->swarm().n_unbeaten; bs += v.p->swarm().n_beaten_seen; }
    r.records = fmt("{\"old_life\": %llu, \"beaten\": %llu, \"unbeaten\": %llu, \"beaten_seen\": %llu}", (unsigned long long) ol, (unsigned long long) bt, (unsigned long long) ub, (unsigned long long) bs);
    uint64_t fl = 0, cr = 0, fh = 0, si = 0;   // v26 (5a.16): the honest members' flags taken, cuts said by a raise, DEADs at once held by the floor, first-seen ALIVEs of the incarnation suspected kept SUSPECT (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; fl += v.p->swarm().n_flags; cr += v.p->swarm().n_cut_raise; fh += v.p->swarm().n_floor_held; si += v.p->swarm().n_same_inc; }
    uint64_t at_ = 0, al = 0, af = 0;   // v27 (5a.17): the honest members' answers that taught, probes answered late, answer times forgotten (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; at_ += v.p->swarm().n_ans_taught; al += v.p->swarm().n_ans_late; af += v.p->swarm().n_ans_forgot; }
    uint64_t vdr = 0, sdr = 0, pfs = 0, wdr = 0;   // v38 (5a.21): the honest members' voided accusations dropped, accusations of themselves dropped with no raise, proofs sent, accusations withdrawn (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; vdr += v.p->swarm().n_voided_drop; sdr += v.p->swarm().n_self_drop; pfs += v.p->swarm().n_proof_sent; wdr += v.p->swarm().n_withdrawn; }
    uint64_t sqe = 0, sqs = 0, sqo = 0, sqa = 0, sqd = 0, sqn = 0, sqp = 0;   // v41 (5a.23): the honest members' suspicions to try, tries sent, answered, ended ALIVE or DEAD before their try, not answered; the subjects' proofs (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; const auto & w = v.p->swarm(); sqe += w.n_stry_entries; sqs += w.n_stry_sent; sqo += w.n_stry_ok; sqa += w.n_stry_alive_first; sqd += w.n_stry_dead_first; sqn += w.n_stry_noans; sqp += w.n_try_proofs; }
    uint64_t rts = 0, rto = 0, rtk = 0, sag = 0;   // v39 (5a.22): the honest members' tries of a DEAD again, those answered, those of a streak (read only)
    for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; rts += v.p->swarm().n_retry_sent; rto += v.p->swarm().n_retry_ok; rtk += v.p->swarm().n_retry_streak; sag += v.p->swarm().n_self_again; }
    r.swim = fmt("{\"flags_taken\": %llu, \"cut_raise\": %llu, \"floor_held\": %llu, \"same_inc_kept\": %llu, \"ans_taught\": %llu, \"ans_late\": %llu, \"ans_forgot\": %llu, \"voided_drop\": %llu, \"self_drop\": %llu, \"proofs_sent\": %llu, \"withdrawn\": %llu, \"retry_sent\": %llu, \"retry_ok\": %llu, \"retry_streak\": %llu, \"self_again\": %llu, \"susp_entries\": %llu, \"susp_tries\": %llu, \"susp_ok\": %llu, \"susp_alive_first\": %llu, \"susp_dead_first\": %llu, \"susp_noans\": %llu, \"try_proofs\": %llu}", (unsigned long long) fl, (unsigned long long) cr, (unsigned long long) fh, (unsigned long long) si,
        (unsigned long long) at_, (unsigned long long) al, (unsigned long long) af, (unsigned long long) vdr, (unsigned long long) sdr, (unsigned long long) pfs, (unsigned long long) wdr, (unsigned long long) rts, (unsigned long long) rto, (unsigned long long) rtk, (unsigned long long) sag, (unsigned long long) sqe, (unsigned long long) sqs, (unsigned long long) sqo, (unsigned long long) sqa, (unsigned long long) sqd, (unsigned long long) sqn, (unsigned long long) sqp);
    { uint64_t ta = 0, tg = 0; for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; ta += v.p->server().n_alive_top; tg += v.p->server().n_alive_again; }   // v42 (5c.14): the honest members' ALIVEs sent with a TOP, their second copies (read only)
      r.swim.pop_back(); r.swim += fmt(", \"top_alive\": %llu, \"top_alive_again\": %llu}", (unsigned long long) ta, (unsigned long long) tg); }
    { uint64_t sad = 0, she = 0; for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; sad += v.p->swarm().n_stry_at_dead; she += v.p->swarm().n_stry_held_end; }   // v45 (5a.24 (3)): the honest members' suspicions tried at their lone DEAD, ended untried by a ticket held (read only)
      r.swim.pop_back(); r.swim += fmt(", \"susp_at_dead\": %llu, \"susp_held_end\": %llu}", (unsigned long long) sad, (unsigned long long) she); }
    { uint64_t lj = 0, bh = 0; for (auto & v : E.vn) { if (v.hostile || v.head || !v.p) continue; lj += v.p->lone_joins(); bh += v.p->bye_heard_n(); }   // v47 (5a.25): the honest members' lone JOINs to keys not their contacts; their goodbyes to keys that reached them or are passive (read only)
      r.swim.pop_back(); r.swim += fmt(", \"lone_joins\": %llu, \"bye_heard\": %llu}", (unsigned long long) lj, (unsigned long long) bh); }
    {   // v50d (round 967, open item G.27's reporting gap): whose counters these are. Every sum above is over the honest members alone, so a
        // case whose acting nodes are hostile (JG1's ten day-join nodes: 5a.25's lone fans are theirs) or whose honest members meet no fault
        // (SP1, D-01) reads 0 in all of them. The line now says how many nodes were summed, how many were left out, and the left-out nodes'
        // own counts of 5a.25's two and of the suspicion's first two (read only: after the case's last event)
      uint64_t nh = 0, nx = 0, ljx = 0, bhx = 0, sex = 0, flx = 0;
      for (auto & v : E.vn) { if (!v.p) continue;
          if (v.hostile || v.head) { nx++; ljx += v.p->lone_joins(); bhx += v.p->bye_heard_n(); sex += v.p->swarm().n_stry_entries; flx += v.p->swarm().n_flags; }
          else nh++; }
      r.swim.pop_back(); r.swim += fmt(", \"nodes_summed\": %llu, \"nodes_left_out\": %llu, \"lone_joins_left_out\": %llu, \"bye_heard_left_out\": %llu, \"susp_entries_left_out\": %llu, \"flags_taken_left_out\": %llu}",
                                       (unsigned long long) nh, (unsigned long long) nx, (unsigned long long) ljx, (unsigned long long) bhx, (unsigned long long) sex, (unsigned long long) flx); }
    {   // v27 (round 372): what the honest members' devices sent, by frame (devices with no hostile node and no head; read only)
        std::set<int> bad; for (auto & v : E.vn) if (v.hostile || v.head) bad.insert(v.dev);
        std::set<int> hon; for (auto & v : E.vn) if (!v.hostile && !v.head && v.p && !bad.count(v.dev)) hon.insert(v.dev);
        std::map<int, double> tot; double on = 0, sent = 0; for (int dv : hon) { const Dev & D = E.dev[(size_t) dv]; on += D.online_us / 1e6; sent += D.sent; for (auto & kv : D.fb) tot[kv.first] += kv.second; }
        std::string by; for (auto & kv : tot) by += fmt("%s\"0x%x\": %.0f", by.empty() ? "" : ", ", kv.first, kv.second);
        r.fbytes = fmt("{\"devices\": %zu, \"online_s\": %.0f, \"sent\": %.0f, \"by\": {%s}}", hon.size(), on, sent, by.c_str());
        // v50d (round 967, G.27): the honest members' PING bytes beside the swim counters: members that probed and met no fault are told from
        // members that never probed (read only)
        { auto pg = tot.find((int) swarm::F_PING); r.swim.pop_back(); r.swim += fmt(", \"ping_bytes\": %.0f}", pg == tot.end() ? 0.0 : pg->second); } }
    {   // v49a+922 (round 922, directory-spec 5c.19's price; read only): the heads' B2, B1 and B3 counts, their draws, SAMPLEs, OBSERVEs, silent, gone and turned slots; sessions the heads' devices opened; datagrams lost to a line down
        uint64_t c[14] = { 0 }; int nh = 0;
        for (auto & v : E.vn) { if (!v.head || !v.p) continue; nh++; const view::Observer & b = v.p->observer();
            const uint64_t x[14] = { b.n_b2, b.n_b2_ctl, b.n_b1_kept, b.n_b1_aged, b.n_b3_skip, b.n_b3_all, b.n_b3_moved, b.n_unans, b.n_draws, b.n_samples, b.n_observes, b.n_silent, b.n_gone, b.n_turns };
            for (int j = 0; j < 14; j++) c[j] += x[j]; }
        r.recover = fmt("{\"heads\": %d, \"b2\": %llu, \"b2_ctl\": %llu, \"b1_kept\": %llu, \"b1_aged\": %llu, \"b3_skip\": %llu, \"b3_all\": %llu, \"b3_moved\": %llu, \"unans\": %llu, \"draws\": %llu, \"samples\": %llu, \"observes\": %llu, \"silent\": %llu, \"gone\": %llu, \"turns\": %llu, \"head_sessions\": %llu, \"line_down_lost\": %llu}",
            nh, (unsigned long long) c[0], (unsigned long long) c[1], (unsigned long long) c[2], (unsigned long long) c[3], (unsigned long long) c[4], (unsigned long long) c[5], (unsigned long long) c[6], (unsigned long long) c[7],
            (unsigned long long) c[8], (unsigned long long) c[9], (unsigned long long) c[10], (unsigned long long) c[11], (unsigned long long) c[12], (unsigned long long) c[13], (unsigned long long) E.n_ses_head, (unsigned long long) E.n_down);
        {   // round 977 (5c.19's B4; read only): the heads' slots emptied by B4, its OBSERVEs, the replacements whose spares were too old, the spares B3 passed over
            uint64_t q[4] = { 0 }; for (auto & v : E.vn) { if (!v.head || !v.p) continue; const view::Observer & b = v.p->observer(); q[0] += b.n_b4; q[1] += b.n_b4_obs; q[2] += b.n_b4_old; q[3] += b.n_b4_skip; }
            r.recover.pop_back(); r.recover += fmt(", \"b4\": %llu, \"b4_obs\": %llu, \"b4_old\": %llu, \"b4_skip\": %llu}", (unsigned long long) q[0], (unsigned long long) q[1], (unsigned long long) q[2], (unsigned long long) q[3]); } }
    if (E.o.quiet_share > 0) {   // v50f (round 974; directory-spec 13.8, 11.2): the quiet members apart (read only, after the case's last event: fields and sizes, no getter that keeps a result)
        // members: the nodes that hold a block and are not hostile; quiet_members: those configured quiet. The bytes are a device's (all
        // its nodes): quiet devices hold a quiet member, full devices hold members and none quiet; a device with a hostile node or a
        // head node is in neither sum (as frame_bytes). quiet_by: the quiet devices' bytes sent by frame, frame_bytes' keys
        std::set<int> bad; for (auto & v : E.vn) if (v.hostile || v.head) bad.insert(v.dev);
        uint64_t nm = 0, nq = 0, refq = 0, crq = 0, crf = 0; size_t actq = 0; std::set<int> qd, fd;
        for (auto & v : E.vn) { if (!v.p || v.hostile || !v.p->conf().member) continue; nm++;
            if (v.quiet) { nq++; refq += v.p->server().n_refused; actq = std::max(actq, v.p->swarm().active_n()); }
            if (!bad.count(v.dev) && E.dev[(size_t) v.dev].quiet) qd.insert(v.dev); }
        for (auto & v : E.vn) if (v.p && !v.hostile && v.p->conf().member && !bad.count(v.dev) && !qd.count(v.dev)) fd.insert(v.dev);
        double qon = 0, qs = 0, qr = 0, fon = 0, fs = 0, fr = 0; std::map<int, double> qtot;
        for (int dv : qd) { const Dev & D = E.dev[(size_t) dv]; qon += D.online_us / 1e6; qs += D.sent; qr += D.recv; for (auto & kv : D.fb) qtot[kv.first] += kv.second; auto c = E.crash_t.find(dv); if (c != E.crash_t.end()) crq += c->second.size(); }
        for (int dv : fd) { const Dev & D = E.dev[(size_t) dv]; fon += D.online_us / 1e6; fs += D.sent; fr += D.recv; auto c = E.crash_t.find(dv); if (c != E.crash_t.end()) crf += c->second.size(); }
        std::string qby; for (auto & kv : qtot) qby += fmt("%s\"0x%x\": %.0f", qby.empty() ? "" : ", ", kv.first, kv.second);
        r.quiet = fmt("{\"share_pct\": %g, \"members\": %llu, \"quiet_members\": %llu, \"quiet_devices\": %zu, \"quiet_online_s\": %.0f, \"quiet_sent\": %.0f, \"quiet_recv\": %.0f, \"quiet_by\": {%s}, \"full_devices\": %zu, \"full_online_s\": %.0f, \"full_sent\": %.0f, \"full_recv\": %.0f, \"quiet_announces\": %llu, \"quiet_observes_refused\": %llu, \"quiet_active_max\": %zu, \"quiet_crashes\": %llu, \"full_crashes\": %llu, \"case\": %s}",
            E.o.quiet_share, (unsigned long long) nm, (unsigned long long) nq, qd.size(), qon, qs, qr, qby.c_str(), fd.size(), fon, fs, fr, (unsigned long long) E.n_quiet_ann, (unsigned long long) refq, actq, (unsigned long long) crq, (unsigned long long) crf, r.qcase.empty() ? "{}" : r.qcase.c_str());
    }
    return r; }
static int def(int v, int d) { return v > 0 ? v : d; }

// ---------------------------------------------------------------- the cases (directory-spec 11.3)
static std::string de0_trace(const Opt & o, uint64_t seed) {
    Emu E(o, seed); HostileSw none; World w = make_swarm(E, 0, 50, 0, 3, none, -1, 20);
    E.at(60, [&E, &w] { E.go_off(E.vn[w.members[1]].dev, true); E.go_off(E.vn[w.members[2]].dev, false); });
    E.run_until(120); E.finish(); return E.trace_hex();
}
static Res c_de0(const Opt & o) {
    Res r; r.rule = "two runs of one seed give one trace; another seed another";
    const std::string a = de0_trace(o, o.seed), b = de0_trace(o, o.seed), c = de0_trace(o, o.seed + 1);
    r.pass = a == b && a != c; r.measures = fmt("{\"seed_a\": \"%s\", \"seed_a_again\": \"%s\", \"seed_b\": \"%s\"}", a.c_str(), b.c_str(), c.c_str()); r.trace = a; return r;
}
static Res c_d01(const Opt & o) {   // a member joins: every head has its card <= 2 s after it was published, 99 of 100 trials
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), H = def(o.heads, 10), T = def(o.trials, 100);
    World w = make_swarm(E, 0, S, T, H, hs);
    std::map<std::pair<int, std::string>, double> got;
    E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_CARD_NEW && E.vn[i].head) { auto k = std::make_pair(i, e.key); if (!got.count(k)) got[k] = e.t; } };
    std::vector<int> all = w.members; all.insert(all.end(), w.pool.begin(), w.pool.end());
    std::vector<int> need((size_t) T, 0), held((size_t) T, 0); std::vector<double> lat;
    // v12 (decision 150, 11.3): the 2 s count from the joiner's publication when it is open, else from its first session to a swarm
    // member being up (that opening is the link's, bounded by 11.2's 20 s: reported, and checked against it)
    std::vector<double> ref((size_t) T, -1), opening((size_t) T, -1); std::vector<char> checked((size_t) T, 0); std::map<int, int> trial_of_dev; std::set<int> member_dev;
    for (int i : all) member_dev.insert(E.vn[(size_t) i].dev);
    for (int k = 0; k < T; k++) trial_of_dev[E.vn[(size_t) w.pool[(size_t) k]].dev] = k;
    auto check = [&E, &w, &all, &need, &held, &got, &lat, &checked](int k, int i, double from) {   // 03.8: every head whose oracle ranks the joiner holds it
        checked[(size_t) k] = 1; if (E.vn[(size_t) i].hostile) return;
        for (int h : w.heads) { if (!oracle(E, h, all, E.ts(), 2.0).count(i)) continue; need[(size_t) k]++;
            const auto & v = E.vn[(size_t) h].p->view(); if (v.count(E.vn[(size_t) i].key)) held[(size_t) k]++;
            auto g = got.find({ h, E.vn[(size_t) i].key }); lat.push_back(g == got.end() ? 1e9 : g->second - from); } };
    E.on_open = [&E, &w, &trial_of_dev, &member_dev, &ref, &opening, &checked, check](int da, int db, int64_t ready) {   // the earliest session up between the joiner's device and a member's, made after its card
        for (int x : { da, db }) { auto it = trial_of_dev.find(x); const int y = x == da ? db : da; if (it == trial_of_dev.end() || !member_dev.count(y)) continue;
            const int k = it->second, i = w.pool[(size_t) k]; if (E.dev[(size_t) x].cls == OPEN || E.vn[(size_t) i].t_pub < 0 || checked[(size_t) k]) continue;
            const double r = ready / 1e6; if (ref[(size_t) k] >= 0 && r >= ref[(size_t) k]) continue;
            ref[(size_t) k] = r; opening[(size_t) k] = r - E.ts();   // (the session's own opening: from its first datagram to its being up)
            E.at(r + 2.0, [&ref, &checked, check, k, i, r] { if (checked[(size_t) k] || ref[(size_t) k] != r) return; check(k, i, r); }); } };
    for (int k = 0; k < T; k++) { const int i = w.pool[k]; E.at(60.0 + 6.0 * k, [&E, &checked, &ref, check, i, k] { E.go_on(E.vn[i].dev); const double t0 = E.ts();
            if (E.dev[(size_t) E.vn[(size_t) i].dev].cls == OPEN) E.at(t0 + 2.0, [check, i, k, t0] { check(k, i, t0); });
            E.at(t0 + 60.0, [&checked, &ref, &E, check, i, k] { if (!checked[(size_t) k] && ref[(size_t) k] < 0) check(k, i, E.ts() - 2.0); }); }); }   // (no session to a member made in 60 s: checked then, a fault)
    E.run_until(60.0 + 6.0 * T + 70);
    int ok = 0, n = 0, vacuous = 0, n_open = 0, n_late = 0; std::vector<double> op, up;
    for (int k = 0; k < T; k++) { const int i = w.pool[(size_t) k]; if (E.dev[(size_t) E.vn[(size_t) i].dev].cls == OPEN) n_open++;
        else { const double x = opening[(size_t) k] < 0 ? 1e9 : opening[(size_t) k]; op.push_back(x); n_late += x > 20.0; up.push_back(ref[(size_t) k] < 0 ? 1e9 : ref[(size_t) k] - E.vn[(size_t) i].t_pub); }
        if (need[(size_t) k] == 0) { vacuous++; continue; } n++; ok += held[(size_t) k] == need[(size_t) k]; }
    Res r; r.rule = "decision 150: every head whose oracle ranks the joiner (5c's TOP rule over the truth) holds its card <= 2 s after it was published (an open joiner) or after its first session to a swarm member was up (a cone or strict joiner: that opening is the link's, <= 11.2's 20 s), in >= 99% of the trials that rank it";
    r.pass = n > 0 && ok * 100 >= 99 * n && n_late == 0;
    r.measures = fmt("{\"trials\": %d, \"ranked_somewhere\": %d, \"passed\": %d, \"ranked_nowhere\": %d, \"p50_s\": %.3f, \"p95_s\": %.3f, \"max_s\": %.3f, \"open_joiners\": %d, \"opening_p50_s\": %.3f, \"opening_p95_s\": %.3f, \"opening_max_s\": %.3f, \"openings_over_20s\": %d, \"card_to_session_p50_s\": %.3f, \"card_to_session_max_s\": %.3f, \"spread\": \"%s\"}",
                     T, n, ok, vacuous, pct(lat, 0.5), pct(lat, 0.95), pct(lat, 1.0), n_open, pct(op, 0.5), pct(op, 0.95), pct(op, 1.0), n_late, pct(up, 0.5), pct(up, 1.0), o.sp.plumtree ? "plumtree" : "lazy");
    return done(E, r);
}
static Res c_d02(const Opt & o) {   // a head asks a swarm member: the answer one round trip later, no third party asked
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), H = def(o.heads, 10), T = def(o.trials, 100);
    World w = make_swarm(E, 0, S, 0, H, hs);
    std::map<int, std::pair<int, double>> asked; int third = 0, answered = 0, in_rtt = 0; std::vector<double> rt;
    E.on_q = [&](int i, int from, int others) { (void) i; (void) from; third += others; };
    E.on_ev = [&](int i, const DirEvent & e) {
        if (e.kind != EV_ANSWER || !E.vn[i].head) return; auto it = asked.find(i); if (it == asked.end()) return;
        const int to = it->second.first, da = E.vn[i].dev, db = E.vn[to].dev; const double t = e.t - it->second.second; answered++; rt.push_back(t);
        auto s = E.ses.find(Emu::pk(da, db)); const double rtt = 2.0 * 1.1 * E.oneway(da, db) / 1e6 + (s != E.ses.end() && s->second.relayed ? 2.0 * E.detour(da, db) / 1e6 : 0);
        if (t <= rtt + 0.001) in_rtt++; asked.erase(it);
    };
    for (int k = 0; k < T; k++) {
        const int h = w.heads[k % H];
        E.at(60.0 + 0.5 * k, [&E, &asked, h, k] {   // v11 (round 326): one of the head's sources (a session that stands: its heartbeats every 10 s; a contact's closed idle), asked with that source's own salts (5c: i and i + 1)
            const auto s = E.vn[h].p->sources(); std::vector<int> sl; for (int j = 0; j < (int) s.size(); j++) if (!s[(size_t) j].empty()) sl.push_back(j); if (sl.empty()) return;
            const int j = sl[(size_t) k % sl.size()]; const std::string to = s[(size_t) j]; const uint8_t salts = (uint8_t) ((1 << j) | (1 << ((j + 1) % 3)));
            asked[h] = { E.by_key[to], E.ts() }; E.vn[h].p->ask(E.ts(), to, 0, 16, salts); E.drain(h); });
    }
    E.run_until(60.0 + 0.5 * T + 30);
    Res r; r.rule = "OBSERVE's first TOP arrives within one round trip of the ask on an open session (x1.1, plus the relay's detour), and the asked member sends nothing to a third party (v11: a source of the head, its own salts; the first full TOP)";
    r.pass = answered >= T * 99 / 100 && in_rtt >= answered * 99 / 100 && third == 0;
    r.measures = fmt("{\"asks\": %d, \"answered\": %d, \"within_one_trip\": %d, \"third_party_messages\": %d, \"p50_s\": %.4f, \"max_s\": %.4f}", T, answered, in_rtt, third, pct(rt, 0.5), pct(rt, 1.0));
    return done(E, r);
}
static void src_line(Emu & E, int head, double t) {   // v50c (round 944c, G.52; a NAMED TEST READ): a head's three source slots: the member, online, since when off, re-drawn; its silences, gones and draws
    DirNode & H = *E.vn[(size_t) head].p; view::Observer & ob = H.observer(); std::string ss; int q = 0;
    for (auto & sk : H.sources()) { if (sk.empty()) ss += fmt("%d:- ", q); else { const int si = idx_of(E, sk); const Dev & sd = E.dev[(size_t) E.vn[(size_t) (si < 0 ? 0 : si)].dev];
            ss += si < 0 ? fmt("%d:? ", q) : fmt("%d:n%d/%s/r%d ", q, si, sd.online ? "on" : fmt("off@%.1f", sd.t_off / 1e6).c_str(), ob.redrawn(q)); } q++; }
    fprintf(g_head_trace, "SRCS t=%.0f head=%d %sn_silent=%llu n_gone=%llu n_draws=%llu\n", t, head, ss.c_str(), (unsigned long long) ob.n_silent, (unsigned long long) ob.n_gone, (unsigned long long) ob.n_draws);
}
static Res c_d03(const Opt & o) {   // goodbye: gone at every head <= 0.5 s; crash: <= 5 s p95, <= 30 s max (DIR-I1)
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), H = def(o.heads, 10), T = def(o.trials, 100);
    World w = make_swarm(E, 0, S, 0, H, hs);
    std::map<std::pair<int, std::string>, double> gone; std::vector<std::pair<int, std::vector<int>>> trials; std::vector<double> t_leave;
    E.on_ev = [&](int i, const DirEvent & e) { if ((e.kind == EV_CARD_GONE || e.kind == EV_LAPSED) && E.vn[i].head) { auto k = std::make_pair(i, e.key); if (!gone.count(k)) gone[k] = e.t; } };
    for (int k = 0; k < T && k < (int) w.members.size(); k++) {
        const int i = w.members[k]; const bool bye = k % 2 == 0;
        E.at(60.0 + 6.0 * k, [&E, &w, &trials, &t_leave, i, bye] {
            std::vector<int> held; for (int h : w.heads) { const auto P = E.vn[h].p->ranked(); if (std::find(P.begin(), P.end(), E.vn[i].key) != P.end()) held.push_back(h); }   // v11 (round 326): the heads that ranked it (11.3's "view"), not every store that held its card
            trials.push_back({ i * 2 + (bye ? 1 : 0), held }); t_leave.push_back(E.ts()); E.go_off(E.vn[i].dev, bye); });
    }
    // v50b (round 944c, open item G.52; a NAMED TEST READ, nothing in the world changes): --head-trace in D-03: each head that ranked a
    // leaving member and has not dropped its card 1, 6, 20 and 60 s after the leave, one head_line; at the end a LATE line for each
    // head-trial over D-03's figures (a goodbye 0.5 s, a crash 5 s). The checks are scheduled here, before the run (an act never adds one).
    if (!o.head_trace.empty() && !g_head_trace) {
        g_ht = HTrace(); for (size_t x = 0; x < E.vn.size(); x++) { std::string w32 = E.vn[x].key; w32.resize(32, '\0'); g_ht.kwi[w32] = (int) x; } for (int h : w.heads) g_ht.heads.insert(h);
        g_head_trace = fopen(o.head_trace.c_str(), "wb"); fprintf(g_head_trace, "# %s seed %llu: --head-trace (D-03); src=[state/inc/listed/card seq] per source slot\n", EMU_VERSION, (unsigned long long) o.seed);
        auto po = E.on_out; E.on_out = [&E, po](int i, const DirOut & m) { if (po) po(i, m); ht_out(E, i, m); };
        auto pe = E.on_ev; E.on_ev = [&E, pe](int i, const DirEvent & e) { if (pe) pe(i, e); ht_ev(E, i, e); };
        for (int k = 0; k < T && k < (int) w.members.size(); k++) for (double d : { 1.0, 6.0, 20.0, 60.0 }) {
            const int i = w.members[k]; const bool bye = k % 2 == 0;
            E.at(60.0 + 6.0 * k + d, [&E, &trials, &gone, k, i, bye, d] { if (k >= (int) trials.size()) return; const std::string kind = fmt("%s+%.0f", bye ? "bye" : "crash", d);
                for (int h : trials[(size_t) k].second) if (!gone.count({ h, E.vn[(size_t) i].key })) { head_line(E, h, i, E.ts(), kind.c_str()); src_line(E, h, E.ts()); } });
        }
    }
    E.run_until(60.0 + 6.0 * T + 40);
    if (g_head_trace) for (size_t j = 0; j < trials.size(); j++) { const int i = trials[j].first / 2; const bool bye = trials[j].first % 2;
        for (int h : trials[j].second) { auto it = gone.find({ h, E.vn[(size_t) i].key }); const double d = it == gone.end() ? 1e9 : it->second - t_leave[j];
            if (d > (bye ? 0.5 : 5.0)) { auto ce = g_ht.card_ev.find({ h, i });
                fprintf(g_head_trace, "LATE trial=%zu %s head=%d member=%d t_leave=%.1f d=%.3f card_ev=%s\n", j, bye ? "bye" : "crash", h, i, t_leave[j], d, ce == g_ht.card_ev.end() ? "-" : ce->second.c_str()); } } }
    int bye_ok = 0, bye_n = 0, ht = 0, ht05 = 0, ht1 = 0; std::vector<double> crash, byes;   // v14 (decision 154 (1)): a goodbye's head-trials (one goodbye at one head that ranked it)
    for (size_t j = 0; j < trials.size(); j++) {
        const int i = trials[j].first / 2; const bool bye = trials[j].first % 2; if (E.vn[i].hostile) continue; bool all = true;
        for (int h : trials[j].second) { auto it = gone.find({ h, E.vn[i].key }); const double d = it == gone.end() ? 1e9 : it->second - t_leave[j];
            if (bye) { if (d > 0.5) all = false; ht++; ht05 += d <= 0.5; ht1 += d <= 1.0; byes.push_back(d); } else crash.push_back(d); }
        if (bye) { bye_n++; bye_ok += all; }
    }
    const bool bye_pass = ht > 0 && ht05 * 100 >= 95 * ht && ht1 == ht, crash_pass = !crash.empty() && pct(crash, 0.95) <= 5.0 && pct(crash, 1.0) <= 30.0;
    Res r; r.rule = "decision 154: goodbye: gone at every head that ranked it <= 0.5 s in >= 95 of 100 head-trials and <= 1 s in all; crash: <= 5 s p95 and <= 30 s max (DIR-I1)"; r.pass = bye_pass && crash_pass;
    r.measures = fmt("{\"goodbyes\": %d, \"goodbye_all_heads_0_5s\": %d, \"goodbye_head_trials\": %d, \"within_0_5s\": %d, \"within_1s\": %d, \"goodbye_p95_s\": %.3f, \"goodbye_max_s\": %.3f, \"goodbye_pass\": %s, \"crash_heads\": %zu, \"crash_p95_s\": %.3f, \"crash_max_s\": %.3f, \"crash_pass\": %s}",
        bye_n, bye_ok, ht, ht05, ht1, pct(byes, 0.95), pct(byes, 1.0), bye_pass ? "true" : "false", crash.size(), pct(crash, 0.95), pct(crash, 1.0), crash_pass ? "true" : "false");
    if (o.quiet_share > 0) {   // v50f (round 974; directory-spec 13.8's owed measure): D-03's head-trials apart by the leaving member's kind; D-03's own rule and measures above are over all of them, as they were. A head that never dropped the card counts 1e9 s, as above
        std::vector<double> cq, cf, bq, bf; int tq = 0, tf = 0;
        for (size_t j = 0; j < trials.size(); j++) { const int i = trials[j].first / 2; const bool bye = trials[j].first % 2; if (E.vn[(size_t) i].hostile) continue; const bool q = E.vn[(size_t) i].quiet; (q ? tq : tf)++;
            for (int h : trials[j].second) { auto it = gone.find({ h, E.vn[(size_t) i].key }); const double d = it == gone.end() ? 1e9 : it->second - t_leave[j]; (bye ? (q ? bq : bf) : (q ? cq : cf)).push_back(d); } }
        r.qcase = fmt("{\"trials_quiet\": %d, \"trials_full\": %d, \"crash_heads_quiet\": %zu, \"crash_p95_s_quiet\": %.3f, \"crash_max_s_quiet\": %.3f, \"crash_heads_full\": %zu, \"crash_p95_s_full\": %.3f, \"crash_max_s_full\": %.3f, \"goodbye_head_trials_quiet\": %zu, \"goodbye_p95_s_quiet\": %.3f, \"goodbye_max_s_quiet\": %.3f, \"goodbye_head_trials_full\": %zu, \"goodbye_p95_s_full\": %.3f, \"goodbye_max_s_full\": %.3f}",
            tq, tf, cq.size(), pct(cq, 0.95), pct(cq, 1.0), cf.size(), pct(cf, 0.95), pct(cf, 1.0), bq.size(), pct(bq, 0.95), pct(bq, 1.0), bf.size(), pct(bf, 0.95), pct(bf, 1.0));
    }
    Res rr = done(E, r);
    if (g_head_trace) { fclose(g_head_trace); g_head_trace = nullptr; E.on_ev = nullptr; E.on_out = nullptr; }   // (v50b)
    return rr;
}
// D-04 and D-05: the head's view kept latest (by sequence) within 5 s while sources die or lie
static Res view_latest_case(const Opt & o, bool d05) {
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 10;   // (v28, G.25 (f): D-05 takes --hostile too; v27 gave it none)
    World w = make_swarm(E, 0, S, 0, 0, hs, -1, 60);   // a change a minute a member, so the view has something to keep up with
    std::vector<int> ranked_by = w.members;   // v11 (round 326): the oracle's members, D-05's hostile sources with them (members of the swarm: they take places)
    for (int h = 0; h < H; h++) {   // the head's three sources: D-04 three honest; D-05 one honest, one old-cards, one hide
        std::vector<int> src;
        for (int s = 0; s < 3; s++) {
            if (d05 && s > 0) { const int d = E.add_dev(OPEN); NodeConf c; c.block = 0; c.reissue_s = 60; if (s == 1) c.h.old_cards = true; else c.h.hide = true; const int i = E.add_node(d, c); ranked_by.push_back(i);
                for (int k = 0; k < 8; k++) E.vn[i].p->contact(E.vn[w.members[E.rng.below(w.members.size())]].key); for (int k = 0; k < 2; k++) E.vn[w.members[E.rng.below(w.members.size())]].p->contact(E.vn[i].key);
                E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); src.push_back(i); }
            else src.push_back(w.members[E.rng.below(w.members.size())]);
        }
        const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true);
        std::vector<std::string> sk; for (int s : src) sk.push_back(E.vn[s].key);
        E.at(12.0 + 0.01 * h, [&E, i, sk] { E.vn[i].p->set_sources(E.ts(), sk); E.vn[i].p->want(E.ts(), 0, 3); E.drain(i); }); w.heads.push_back(i);   // v5: the test switch (named): these three are its sources
        if (!d05) { const int dead = src[0]; E.at(60.0, [&E, dead] { E.go_off(E.vn[dead].dev, false); }); }
    }
    int checks = 0, right = 0, early = 0;
    E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_LAPSED && E.vn[i].head) { auto it = E.by_key.find(e.key); if (it != E.by_key.end() && E.dev[E.vn[it->second].dev].online) early++; } };
    const bool from_third = d05 || hs.kind == "hide";   // v11b (round 326): a source may hide (D-05, or D-04's given sources under `hide`): from the hiding count's own time (5c: none in an hour's first 2 minutes, then 60 s and 3 strikes)
    for (double t = from_third ? 12.0 + 180.0 : 70.0; t <= 60 + mins * 60; t += 10) E.at(t, [&E, &w, &checks, &right, &ranked_by] { for (int h : w.heads) { checks++; right += view_right(E, h, ranked_by, E.ts(), -1, true); } });   // v5: D-05 from the head's third minute (G.5 (f)'s 60 s and three heartbeats)
    E.run_until(60 + mins * 60 + 1);
    Res r; r.rule = d05 ? "with one source old-cards and one hide, the head's ranked set equals the oracle's (by sequence) within 5 s in >= 99% of the checks from its third minute"
                        : "one of the head's three sources dies: the view stays right (by sequence) within 5 s in >= 99% of the checks, and no card lapses while its member is online";
    r.pass = right * 100 >= 99 * checks && (d05 || early == 0);
    r.measures = fmt("{\"checks\": %d, \"right\": %d, \"lapsed_early\": %d}", checks, right, early); return done(E, r);
}
// D-06 and P44: churn; the view right within 5 s in >= 99% of a head's minutes
// v48g (round 877; tests owed 308; NAMED TEST READS, nothing in the world changes): --dht-log and --cache-log (D-06, P44)
static FILE * g_dht_log = nullptr, * g_cache_log = nullptr;
struct CRead {
    struct Life { double t_on = -2, next_w = -1, t_w = -1; std::vector<std::string> hints; };   // the host's dir.cache as mt-node writes it (10.8 (1))
    struct Ret { int node = -1; double t = 0, away = 0, h_age = -1; bool first = true, bye = false; int c_n = 0, c_on = 0, c_ro = 0, h_n = 0, h_on = 0, h_ro = 0, g = 0; };
    std::map<int, Life> life; std::vector<Ret> rets; std::map<int, size_t> open_ret; std::map<int, bool> last_bye; std::map<int, double> last_off; std::set<int> mem;
    int n_first = 0, n_back = 0, nb10 = 0, nb60 = 0, nb_more = 0, nb_none = 0, all_off = 0, all_off_long = 0, all_off_cache_on = 0, all_off_cache_ro = 0;
    uint64_t g_off = 0, g_on = 0, g_ans = 0, g_addr = 0, g_live = 0, p_n = 0, q_n = 0, q_sent = 0, q_x = 0, q_off = 0, q_router = 0, a_n = 0, a_sent = 0;
};
static CRead g_cr;
static bool cr_on(Emu & E, const std::string & k, bool * open) { auto it = E.by_key.find(k); if (it == E.by_key.end()) { if (open) *open = false; return false; } const Dev & d = E.dev[(size_t) E.vn[(size_t) it->second].dev]; if (open) *open = d.cls == OPEN; return d.online; }
static void cr_line(Emu & E, const CRead::Ret & R, double nb, bool off) {
    if (!g_cache_log) return; const Dev & d = E.dev[(size_t) E.vn[(size_t) R.node].dev];
    char nbs[48]; if (nb >= 0) snprintf(nbs, sizeof nbs, "%.1f", nb); else snprintf(nbs, sizeof nbs, "%s", off ? "none (offline again)" : "none in 300 s");
    fprintf(g_cache_log, "R t=%.1f node=%d dev=%d cls=%s %s away=%.0f left=%s contacts=%d on=%d reach_on=%d cache=%d age=%.0f on=%d reach_on=%d dht_G=%d first_nb=%s\n", R.t, R.node, E.vn[(size_t) R.node].dev,
            d.cls == OPEN ? "open" : d.cls == CONE ? "cone" : "strict", R.first ? "first" : "back", R.first ? 0.0 : R.away, R.first ? "-" : R.bye ? "bye" : "crash", R.c_n, R.c_on, R.c_ro, R.h_n, R.h_age, R.h_on, R.h_ro, R.g, nbs);
    if (R.first) g_cr.n_first++; else g_cr.n_back++;
    if (nb >= 0 && nb <= 10) g_cr.nb10++; else if (nb >= 0 && nb <= 60) g_cr.nb60++; else if (nb > 60) g_cr.nb_more++; else g_cr.nb_none++;
    if (!R.first && R.c_on == 0) { g_cr.all_off++; if (nb < 0 || nb > 60) g_cr.all_off_long++; if (R.h_on > 0) g_cr.all_off_cache_on++; if (R.h_ro > 0) g_cr.all_off_cache_ro++; }
}
static void cr_poll(Emu & E) {   // each second: the host's cache writes on mt-node's schedule; a return's first neighbour
    const double t = E.ts();
    for (int i : g_cr.mem) { const VN & v = E.vn[(size_t) i]; const Dev & d = E.dev[(size_t) v.dev]; if (!d.online) continue;
        CRead::Life & L = g_cr.life[i]; const double ton = d.t_on / 1e6;
        if (L.t_on != ton) { L.t_on = ton; L.next_w = ton + 60; }
        if (t >= L.next_w) { L.hints = v.p->cache_hints(64, 4); L.t_w = t; L.next_w += 600; } }
    for (auto it = g_cr.open_ret.begin(); it != g_cr.open_ret.end();) { const CRead::Ret & R = g_cr.rets[it->second]; const VN & v = E.vn[(size_t) R.node]; const Dev & d = E.dev[(size_t) v.dev];
        const bool nb = d.online && v.p->swarm().active_n() > 0;
        if (nb || !d.online || t - R.t >= 300) { cr_line(E, R, nb ? t - R.t : -1, !d.online); it = g_cr.open_ret.erase(it); } else ++it; }
}
static void cr_setup(Emu & E, const std::vector<int> & all, double mins) {
    g_cr = CRead(); for (int i : all) g_cr.mem.insert(i);
    if (g_cache_log) {
        E.on_off = [&E](int d, bool bye) { for (int i : E.dev[(size_t) d].nodes) { if (!g_cr.mem.count(i)) continue; g_cr.last_bye[i] = bye; g_cr.last_off[i] = E.ts();
            if (bye) { CRead::Life & L = g_cr.life[i]; L.hints = E.vn[(size_t) i].p->cache_hints(64, 4); L.t_w = E.ts(); } } };   // mt-node writes the cache at quit, before the goodbye
        E.on_on = [&E](int d) { for (int i : E.dev[(size_t) d].nodes) { if (!g_cr.mem.count(i)) continue;
            auto op = g_cr.open_ret.find(i); if (op != g_cr.open_ret.end()) { cr_line(E, g_cr.rets[op->second], -1, true); g_cr.open_ret.erase(op); }
            CRead::Ret R; R.node = i; R.t = E.ts(); auto lo = g_cr.last_off.find(i); R.first = lo == g_cr.last_off.end(); if (!R.first) { R.away = R.t - lo->second; R.bye = g_cr.last_bye[i]; }
            for (auto & k : E.vn[(size_t) i].p->contacts()) { bool op2 = false; R.c_n++; if (cr_on(E, k, &op2)) { R.c_on++; if (op2) R.c_ro++; } }
            auto lf = g_cr.life.find(i); if (lf != g_cr.life.end() && lf->second.t_w >= 0) { R.h_age = R.t - lf->second.t_w; for (auto & k : lf->second.hints) { bool op2 = false; R.h_n++; if (cr_on(E, k, &op2)) { R.h_on++; if (op2) R.h_ro++; } } }
            g_cr.rets.push_back(R); g_cr.open_ret[i] = g_cr.rets.size() - 1; } };
        for (double t = 1; t <= mins * 60 + 30; t += 1) E.at(t, [&E] { cr_poll(E); });
    }
    if (g_dht_log) {
        E.on_dht = [&E](int from, const std::string & b, bool on, const std::vector<std::string> * peers) {
            const char k = b[0]; auto op = g_cr.open_ret.find(from); if (k == 'G' && op != g_cr.open_ret.end()) g_cr.rets[op->second].g++;
            if (k == 'P') { g_cr.p_n++; return; }
            if (k != 'G') return;
            if (!on) { g_cr.g_off++; fprintf(g_dht_log, "G t=%.2f node=%d %s off: dropped (the case's DHT is off: no answer)\n", E.ts(), from, E.vn[(size_t) from].head ? "head" : "member"); return; }
            g_cr.g_on++; int live = 0; std::string s; if (peers) { g_cr.g_addr += peers->size(); if (!peers->empty()) g_cr.g_ans++;
                for (auto & a : *peers) { const size_t bar = a.find('|'); const std::string key = bar == std::string::npos ? a : a.substr(bar + 1); auto it = E.by_key.find(key);
                    if (it == E.by_key.end()) { s += " ?"; continue; } const VN & w = E.vn[(size_t) it->second]; const Dev & dw = E.dev[(size_t) w.dev];
                    const bool fresh = w.p->own_issued() >= 0; if (dw.online && fresh) live++;
                    s += " n" + std::to_string(it->second) + (dw.online ? ":on" : ":off") + (dw.cls == OPEN ? "/open" : "/nat") + (fresh ? "/card" : "/nocard"); } }
            if (live) g_cr.g_live++;
            fprintf(g_dht_log, "G t=%.2f node=%d %s on: %zu address(es), %d online with a card:%s\n", E.ts(), from, E.vn[(size_t) from].head ? "head" : "member", peers ? peers->size() : (size_t) 0, live, s.c_str()); };
        E.on_raw_fate = [&E](int from, int to, bool q, const char * fate) { if (q) { g_cr.q_n++; const std::string f = fate; if (f == "sent" || f == "same") g_cr.q_sent++; else if (f == "x") g_cr.q_x++; else if (f == "off") g_cr.q_off++; else g_cr.q_router++; } else { g_cr.a_n++; if (std::string(fate) == "sent") g_cr.a_sent++; }
            fprintf(g_dht_log, "%s t=%.2f from=%d to=%d %s\n", q ? "Q" : "A", E.ts(), from, to, fate); };
    }
}
static void cr_end(Emu & E) {
    if (g_cache_log) { for (auto & kv : g_cr.open_ret) cr_line(E, g_cr.rets[kv.second], -1, false); g_cr.open_ret.clear();
        fprintf(g_cache_log, "# end %.0f: returns %d (first %d, back %d); the first neighbour within 10 s %d, 10-60 s %d, later %d, none (offline again, or 300 s) %d\n", E.ts(), g_cr.n_first + g_cr.n_back, g_cr.n_first, g_cr.n_back, g_cr.nb10, g_cr.nb60, g_cr.nb_more, g_cr.nb_none);
        fprintf(g_cache_log, "# end: back with every contact of the emulator's offline %d (alone over 60 s or never %d); of them, the host's cache with an online key %d, with a reachable online key %d\n", g_cr.all_off, g_cr.all_off_long, g_cr.all_off_cache_on, g_cr.all_off_cache_ro);
        fclose(g_cache_log); g_cache_log = nullptr; E.on_off = nullptr; E.on_on = nullptr; }
    if (g_dht_log) { fprintf(g_dht_log, "# end %.0f: lookups with the case's DHT off %llu, on %llu (answered with an address %llu, %llu addresses, with an online key holding a card %llu); announces %llu; Qs %llu (sent %llu, across the cut %llu, offline %llu, the router's %llu); answers %llu (sent %llu)\n", E.ts(),
            (unsigned long long) g_cr.g_off, (unsigned long long) g_cr.g_on, (unsigned long long) g_cr.g_ans, (unsigned long long) g_cr.g_addr, (unsigned long long) g_cr.g_live, (unsigned long long) g_cr.p_n,
            (unsigned long long) g_cr.q_n, (unsigned long long) g_cr.q_sent, (unsigned long long) g_cr.q_x, (unsigned long long) g_cr.q_off, (unsigned long long) g_cr.q_router, (unsigned long long) g_cr.a_n, (unsigned long long) g_cr.a_sent);
        fclose(g_dht_log); g_dht_log = nullptr; E.on_dht = nullptr; E.on_raw_fate = nullptr; }
}
static Res churn_case(const Opt & o, bool p44) {
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, p44 ? 400 : 200), H = def(o.heads, 10);
    const double mins = o.minutes > 0 ? o.minutes : (p44 ? 20 : 35);
    World w = make_swarm(E, 0, S, S, H, hs);
    if (p44) { for (size_t d = 0; d < E.dev.size(); d++) E.dev[d].group = (int) (d % 2); E.part_g = 2; E.part_t0 = 300000000; E.part_t1 = 900000000; }
    std::vector<int> all = w.members; all.insert(all.end(), w.pool.begin(), w.pool.end());
    Ref152 r152; std::set<int> mdev; for (int i : all) mdev.insert(E.vn[(size_t) i].dev);   // v13 (decision 152): the joiners' first sessions to a member up
    E.on_open = [&E, &r152, &mdev](int da, int db, int64_t ready) {
        for (int x : { da, db }) { const int y = x == da ? db : da; auto u = r152.on.find(x); if (u == r152.on.end() || !mdev.count(y) || E.dev[(size_t) x].cls == OPEN) continue;
            const double r = ready / 1e6; if (u->second.second < 0 || r < u->second.second) u->second.second = r; } };
    for (double m = 60; m < mins * 60; m += 60) E.at(m, [&E, &r152, all, m] {   // each minute: 10% of the online leave, 10% of the offline arrive, at uniform times
        std::vector<int> on, off; for (int i : all) (E.dev[E.vn[i].dev].online ? on : off).push_back(i);
        const int nl = (int) (on.size() / 10), na = (int) (off.size() / 10);
        for (int k = 0; k < nl; k++) { const int i = on[E.rng.below(on.size())]; const bool bye = E.rng.u() < 0.7; E.at(m + E.rng.range(0, 60), [&E, i, bye] { E.go_off(E.vn[i].dev, bye); }); }
        for (int k = 0; k < na; k++) { const int i = off[E.rng.below(off.size())]; E.at(m + E.rng.range(0, 60), [&E, &r152, i] { const int dv = E.vn[(size_t) i].dev; if (E.dev[(size_t) dv].online) return;
            r152.on[dv] = { E.ts(), -1.0 }; E.go_on(dv); if (E.dev[(size_t) dv].cls == OPEN) r152.on[dv].second = E.vn[(size_t) i].t_pub; }); }   // (v13: the joiner noted before go_on, whose sends open its first sessions)
    });
    int checks = 0, right = 0, after = 0, after_right = 0;
    std::vector<double> rk_other, alive_other;   // v35 (round 702, P44 reported only): the cut's other side still ranked by a head, and held ALIVE across it
    int why_s[3] = { 0, 0, 0 }, why_a[3] = { 0, 0, 0 }; std::vector<double> abs_s, abs_a; int cls_s[7] = { 0, 0, 0, 0, 0, 0, 0 }, cls_a[7] = { 0, 0, 0, 0, 0, 0, 0 }; int tr_s[6] = { 0, 0, 0, 0, 0, 0 }, tr_a[6] = { 0, 0, 0, 0, 0, 0 };   // (v41b: traced)   // (v39c)   // v36 (round 706): the checks with each reason, split and joined; the absent members
    // v44b (round 728; a NAMED TEST READ, nothing in the world changes): --key-trace NODE OUT
    FILE * ktf = nullptr; const int KT = o.key_trace;
    if (KT >= 0 && KT < (int) E.vn.size() && !o.key_trace_out.empty()) ktf = fopen(o.key_trace_out.c_str(), "wb");
    if (ktf) { const std::string K = E.vn[(size_t) KT].key; const uint16_t blk = E.vn[(size_t) KT].p->conf().block;
        fprintf(ktf, "# %s seed %llu: node %d (device %d, group %d) traced\n", EMU_VERSION, (unsigned long long) o.seed, KT, E.vn[(size_t) KT].dev, E.dev[(size_t) E.vn[(size_t) KT].dev].group);
        for (size_t i = 0; i < E.vn.size(); i++) { if ((int) i == KT) continue; const int ii = (int) i;
            E.vn[i].p->swarm().set_trace([&E, ktf, K, ii](double t, int w, const std::string & sj, const std::string & a, const std::string & b) { if (sj != K) return;
                auto tok = [&E](const std::string & x) { auto it = E.by_key.find(x); if (it != E.by_key.end()) return "n" + std::to_string(it->second); std::string o; for (char c : x) { if (o.size() >= 12) break; if (c > 32 && c < 127) o.push_back(c); } return o.empty() ? std::string("-") : o; };
                fprintf(ktf, "S %.2f %d %d %d %s %s\n", t, ii, E.dev[(size_t) E.vn[(size_t) ii].dev].group, w, tok(a).c_str(), tok(b).c_str()); }); }
        E.on_out = [&E, ktf, KT, K](int i, const DirOut & m) { if (m.bytes.empty()) return; auto it = E.by_key.find(m.to_key); const int j = it == E.by_key.end() ? -1 : it->second;   // (v46b, round 801: the fate, I and F lines)
            const char * fate = "?"; if (j >= 0) { const int da = E.vn[(size_t) i].dev, db = E.vn[(size_t) j].dev; fate = da == db ? "-" : E.crosses(da, db) ? "x" : !E.dev[(size_t) db].online ? "off" : "-"; }
            const int gi = E.dev[(size_t) E.vn[(size_t) i].dev].group, gj = j >= 0 ? E.dev[(size_t) E.vn[(size_t) j].dev].group : -1; const unsigned ty = (unsigned) (uint8_t) m.bytes[0];
            if (i == KT) fprintf(ktf, "O %.2f %d %d 0x%02x %s\n", E.ts(), j, gj, ty, fate);
            else if (j == KT) fprintf(ktf, "I %.2f %d %d 0x%02x %s\n", E.ts(), i, gi, ty, fate);
            else if (ty == 0x02 && m.bytes.find(K) != std::string::npos) fprintf(ktf, "F %.2f %d -> %d %d %s\n", E.ts(), i, j, gj, fate); };
        E.vn[(size_t) KT].p->swarm().set_trace([&E, ktf](double t, int w, const std::string & sj, const std::string & a, const std::string & b) {   // (v46b: the node's own steps, every subject)
            auto tok = [&E](const std::string & x) { auto it = E.by_key.find(x); if (it != E.by_key.end()) return "n" + std::to_string(it->second); std::string o; for (char c : x) { if (o.size() >= 12) break; if (c > 32 && c < 127) o.push_back(c); } return o.empty() ? std::string("-") : o; };
            fprintf(ktf, "K %.2f %d %s %s %s\n", t, w, tok(sj).c_str(), tok(a).c_str(), tok(b).c_str()); });
        for (double t = 300; t <= mins * 60; t += 30) E.at(t, [&E, ktf, KT, K, blk, all] { const double tn = E.ts();
            if (E.dev[(size_t) E.vn[(size_t) KT].dev].online) { fprintf(ktf, "A %.0f", tn); for (auto & a : E.vn[(size_t) KT].p->swarm().active()) { auto it = E.by_key.find(a); if (it != E.by_key.end()) fprintf(ktf, " %d(%d)", it->second, E.dev[(size_t) E.vn[(size_t) it->second].dev].group); } fprintf(ktf, "\n"); }
            int n[2][7] = { { 0 } }; for (int m : all) { const VN & v = E.vn[(size_t) m]; if (m == KT || v.p->conf().block != blk || !E.dev[(size_t) v.dev].online) continue; const int g = E.dev[(size_t) v.dev].group & 1;
                n[g][0]++; if (v.p->swarm().holds_ticket(K)) n[g][1]++; const int st = v.p->swarm().state_of(K); n[g][st == swarm::M_ALIVE ? 2 : st == swarm::M_SUSPECT ? 3 : st == swarm::M_DEAD ? 4 : st == swarm::M_LEFT ? 5 : 6]++; }
            fprintf(ktf, "P %.0f g0 %d %d %d %d %d %d %d | g1 %d %d %d %d %d %d %d | online %d\n", tn, n[0][0], n[0][1], n[0][2], n[0][3], n[0][4], n[0][5], n[0][6], n[1][0], n[1][1], n[1][2], n[1][3], n[1][4], n[1][5], n[1][6], E.dev[(size_t) E.vn[(size_t) KT].dev].online ? 1 : 0); }); }
    int gt_s[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }, gt_a[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }, gt_d[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };   // v43b (round 726): the members ranked while gone, traced (split, joined, D-06)
    if (!o.gone_log.empty() && !g_gone_log) g_gone_log = fopen(o.gone_log.c_str(), "wb");
    if (!o.absent_log.empty() && !g_absent_log) g_absent_log = fopen(o.absent_log.c_str(), "wb");   // (v46c)
    // v48d (round 823; NAMED TEST READS, nothing in the world changes): --uh-log, --head-trace, --top-trace; D-06's wrong minutes by class
    struct D06 { int cls[7] = { 0, 0, 0, 0, 0, 0, 0 }, tr[6] = { 0, 0, 0, 0, 0, 0 }, wrong[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }, why[3] = { 0, 0, 0 }, young_abs = 0; } d06;
    if (!o.uh_log.empty() || !o.head_trace.empty() || !o.top_trace.empty()) { g_ht = HTrace(); for (size_t x = 0; x < E.vn.size(); x++) { std::string w32 = E.vn[x].key; w32.resize(32, '\0'); g_ht.kwi[w32] = (int) x; } for (int h : w.heads) g_ht.heads.insert(h); }
    if (!o.uh_log.empty() && !g_uh_log) { g_uh_log = fopen(o.uh_log.c_str(), "wb"); fprintf(g_uh_log, "# %s seed %llu: --uh-log (%s)\n", EMU_VERSION, (unsigned long long) o.seed, p44 ? "P44" : "D-06");
        for (double t = 1; t <= mins * 60 + 30; t += 1) E.at(t, [&E, &w] { uh_poll(E, w.heads); }); }
    if (o.rank_read) { for (double t = 1; t <= mins * 60 + 30; t += 1) E.at(t, [&E, &w] { rank_read_poll(E, w.heads); }); }   // v49a (round 907): --rank-read 1
    if (!o.dht_log.empty() && !g_dht_log) { g_dht_log = fopen(o.dht_log.c_str(), "wb"); fprintf(g_dht_log, "# %s seed %llu: --dht-log (%s); G: a lookup and its answer (n<node>:online/router/card); P: announces counted; Q and A: a raw datagram's fate\n", EMU_VERSION, (unsigned long long) o.seed, p44 ? "P44" : "D-06"); }   // (v48g)
    if (!o.cache_log.empty() && !g_cache_log) { g_cache_log = fopen(o.cache_log.c_str(), "wb"); fprintf(g_cache_log, "# %s seed %llu: --cache-log (%s); R: a member's return: its contacts as the emulator gives them, the cache mt-node's host would have given it (cache_hints(64, 4) at its goodbye or its last 10-minute write), online at the return; its lookups while alone; its first neighbour\n", EMU_VERSION, (unsigned long long) o.seed, p44 ? "P44" : "D-06"); }   // (v48g)
    if (g_dht_log || g_cache_log) cr_setup(E, all, mins);   // (v48g)
    if (!o.top_trace.empty() && !g_top_trace) { g_top_trace = fopen(o.top_trace.c_str(), "wb"); fprintf(g_top_trace, "# %s seed %llu: --top-trace (%s); per source slot j and salt s: cut over its candidates / cut over the truth's, r=rank/candidates, u=untrue keys ahead, L=listed to the head, last, st=its record\n", EMU_VERSION, (unsigned long long) o.seed, p44 ? "P44" : "D-06"); }
    if (!o.head_trace.empty() && !g_head_trace) { g_head_trace = fopen(o.head_trace.c_str(), "wb"); fprintf(g_head_trace, "# %s seed %llu: --head-trace (%s); src=[state/inc/listed/card seq] per source slot\n", EMU_VERSION, (unsigned long long) o.seed, p44 ? "P44" : "D-06");
        auto po = E.on_out; E.on_out = [&E, po](int i, const DirOut & m) { if (po) po(i, m); ht_out(E, i, m); };
        auto pe = E.on_ev; E.on_ev = [&E, pe](int i, const DirEvent & e) { if (pe) pe(i, e); ht_ev(E, i, e); }; }
    // v14 (decision 154 (2)): a member is demanded only after it stood 5 s without a break in the truth's TOP: each head's oracle
    // sampled each second over the 5 s before the check (T - 5 .. T), the samples intersected (the gone side's 5 s is the check's)
    // v22 (decision 202 (3)): the sampled TOP over every online member that published (a joiner from its first session up), no
    // grace for a place; demanded once it stood 5 s in it and its own card is out 5 s (a joiner's first session up 5 s). v14-v21's
    // samples kept a newcomer out of the truth's TOP until its card was 5 s old, so the member it displaced, which no honest source
    // lists once it holds the newcomer, stayed demanded for those 5 s
    std::map<int, std::set<int>> stood;
    auto sample = [&E, &w, &stood, &r152, &all, p44](double T, bool first) { for (int h : w.heads) { const int grp = p44 && T >= 300 && T < 900 ? E.dev[(size_t) E.vn[(size_t) h].dev].group : -1;
            const std::set<int> o = oracle(E, h, all, E.ts(), 0.0, grp, &r152); if (first) { stood[h] = o; continue; } std::set<int> x; for (int i : stood[h]) if (o.count(i)) x.insert(i); stood[h].swap(x); } };
    for (double t = 300; t <= mins * 60; t += 60) { const double T = t + 30; if (p44 && !(T < 900) && !(T >= 960)) continue;
        for (int s = 5; s >= 1; s--) E.at(T - s, [&sample, T, s] { sample(T, s == 5); });
        E.at(T, [&E, &w, &checks, &right, &after, &after_right, &r152, &stood, &sample, &all, &rk_other, &alive_other, &why_s, &why_a, &abs_s, &abs_a, &cls_s, &cls_a, &tr_s, &tr_a, &gt_s, &gt_a, &gt_d, &d06, p44, T] {
            sample(T, false); const double tn = E.ts();
            if (p44 && tn >= 300 && tn < 900) {   // v35 (round 702; a NAMED TEST READ, nothing in the world changes): G.27 (bc)-(bd) read from the line
                auto live = [&E](int i) { const VN & v = E.vn[(size_t) i]; return !v.hostile && E.dev[(size_t) v.dev].online; };
                for (int g = 0; g < 2; g++) { int n = 0;
                    for (int x : all) { if (!live(x) || E.dev[(size_t) E.vn[(size_t) x].dev].group == g) continue;
                        for (int m : all) { if (!live(m) || E.dev[(size_t) E.vn[(size_t) m].dev].group != g) continue; if (E.vn[(size_t) m].p->swarm().state_of(E.vn[(size_t) x].key) == swarm::M_ALIVE) { n++; break; } } }
                    alive_other.push_back(n); }
                for (int h : w.heads) { int n = 0; const int gh = E.dev[(size_t) E.vn[(size_t) h].dev].group;
                    for (auto & k : E.vn[(size_t) h].p->ranked()) { auto it = E.by_key.find(k); if (it != E.by_key.end() && live(it->second) && E.dev[(size_t) E.vn[(size_t) it->second].dev].group != gh) n++; }
                    rk_other.push_back(n); } }
            for (int h : w.heads) { std::set<int> need; for (int i : stood[h]) { const VN & v = E.vn[(size_t) i]; if (v.t_pub < 0 || v.t_pub > tn - 5.0) continue;   // (v22: its card out 5 s; a joiner's first session up 5 s)
                    auto u = r152.on.find(v.dev); if (u != r152.on.end() && std::min(u->second.second >= 0 ? u->second.second : 1e18, u->second.first + 60.0) > tn - 5.0) continue; need.insert(i); }
                if (p44 && tn >= 300 && tn < 900) { checks++; right += view_right(E, h, all, tn, E.dev[E.vn[h].dev].group, false, &r152, &need);
                    int wy[3]; view_why(E, h, tn, E.dev[E.vn[h].dev].group, need, wy, cls_s, tr_s, gt_s); for (int q = 0; q < 3; q++) if (wy[q]) why_s[q]++; abs_s.push_back(wy[1]); if (g_uh_log) uh_check(E, h, tn, need, wy); }   // (v36; v48d: uh_check)
                else if (p44 && tn >= 960) { after++; after_right += view_right(E, h, all, tn, -1, false, &r152, &need);
                    int wy[3]; view_why(E, h, tn, -1, need, wy, cls_a, tr_a, gt_a); for (int q = 0; q < 3; q++) if (wy[q]) why_a[q]++; abs_a.push_back(wy[1]); if (g_uh_log) uh_check(E, h, tn, need, wy); }   // (v36; v48d: uh_check)
                else if (!p44) { checks++; right += view_right(E, h, all, tn, -1, false, &r152, &need); int wy[3]; view_why(E, h, tn, -1, need, wy, d06.cls, d06.tr, gt_d);   // (v43b: the gone ranked traced, read only; v48d: the classes, read only)
                    for (int q = 0; q < 3; q++) if (wy[q]) d06.why[q]++; d06.wrong[(wy[0] ? 1 : 0) | (wy[1] ? 2 : 0) | (wy[2] ? 4 : 0)]++;   // v48d (round 823, tests owed 308): the wrong head-minutes by class
                    { const auto & hv = E.vn[(size_t) h].p->view(); for (int i : need) { const VN & v = E.vn[(size_t) i]; if (!v.hostile && !hv.count(v.key) && tn - v.t_pub < 60) d06.young_abs++; } }
                    if (g_uh_log) uh_check(E, h, tn, need, wy); }
            }
        }); }
    E.run_until(mins * 60 + 31);
    if (o.rank_read) fprintf(stderr, "rank-read: %llu reads of a head, their sum %llu (v49a, round 907)\n", g_rr_n, g_rr_sum);
    if (g_gone_log) { fclose(g_gone_log); g_gone_log = nullptr; }   // (v43b)
    if (g_absent_log) { fclose(g_absent_log); g_absent_log = nullptr; }   // (v46c)
    if (g_uh_log) { uint64_t hu = 0, hr = 0, au = 0, ar = 0; for (size_t x = 0; x < E.vn.size(); x++) { const auto & ob = E.vn[x].p->observer(); au += ob.n_unheard; ar += ob.n_reheard; if (g_ht.heads.count((int) x)) { hu += ob.n_unheard; hr += ob.n_reheard; } }   // (v48d)
        fprintf(g_uh_log, "# end %.0f: the heads' n_unheard %llu, n_reheard %llu; every node's %llu, %llu\n", E.ts(), (unsigned long long) hu, (unsigned long long) hr, (unsigned long long) au, (unsigned long long) ar); fclose(g_uh_log); g_uh_log = nullptr; }
    if (g_head_trace) { fclose(g_head_trace); g_head_trace = nullptr; E.on_ev = nullptr; E.on_out = nullptr; }   // (v48d)
    if (g_top_trace) { fclose(g_top_trace); g_top_trace = nullptr; }   // (v48d)
    if (g_dht_log || g_cache_log) cr_end(E);   // (v48g)
    if (ktf) { fprintf(ktf, "# end %.0f\n", E.ts()); fclose(ktf); ktf = nullptr; for (auto & v : E.vn) v.p->swarm().set_trace(nullptr); E.on_out = nullptr; }   // (v44b)
    Res r;
    if (p44) { r.rule = "split 10 min: each half's view right (D-06's rule) in >= 99% of the head-minutes; joined: every view right again <= 60 s after (checked from 990 s on); decision 152: the oracle's last by each source's own record, a joiner from its first session up; decision 154: a member demanded only after it stood 5 s in the truth's TOP (sampled each second, intersected); decision 202 (3): that TOP over every online member that published, the member's card out 5 s";
               r.pass = right * 100 >= 99 * checks && after_right == after && after > 0;
               r.measures = fmt("{\"split_checks\": %d, \"split_right\": %d, \"after_checks\": %d, \"after_right\": %d, \"partition_drops\": %llu, \"ranked_other_p50\": %.0f, \"ranked_other_max\": %.0f, \"alive_other_p50\": %.0f, \"alive_other_max\": %.0f, \"split_why_gone_ranked\": %d, \"split_why_absent\": %d, \"split_why_unranked\": %d, \"split_absent_p50\": %.0f, \"split_absent_max\": %.0f, \"after_why_gone_ranked\": %d, \"after_why_absent\": %d, \"after_why_unranked\": %d, \"after_absent_p50\": %.0f, \"after_absent_max\": %.0f}",
                                checks, right, after, after_right, (unsigned long long) E.n_part, pct(rk_other, 0.5), pct(rk_other, 1.0), pct(alive_other, 0.5), pct(alive_other, 1.0),
                                why_s[0], why_s[1], why_s[2], pct(abs_s, 0.5), pct(abs_s, 1.0), why_a[0], why_a[1], why_a[2], pct(abs_a, 0.5), pct(abs_a, 1.0));
               r.measures.pop_back(); r.measures += fmt(", \"absent_by_split\": [%d, %d, %d, %d, %d, %d, %d], \"absent_by_after\": [%d, %d, %d, %d, %d, %d, %d]}", cls_s[0], cls_s[1], cls_s[2], cls_s[3], cls_s[4], cls_s[5], cls_s[6], cls_a[0], cls_a[1], cls_a[2], cls_a[3], cls_a[4], cls_a[5], cls_a[6]);
               r.measures.pop_back(); r.measures += fmt(", \"absent_trace_split\": [%d, %d, %d, %d, %d, %d], \"absent_trace_after\": [%d, %d, %d, %d, %d, %d]}", tr_s[0], tr_s[1], tr_s[2], tr_s[3], tr_s[4], tr_s[5], tr_a[0], tr_a[1], tr_a[2], tr_a[3], tr_a[4], tr_a[5]);
               { uint64_t uo = 0, rh = 0, ud = 0, ul = 0; for (auto & v : E.vn) { uo += v.p->observer().n_unheard; rh += v.p->observer().n_reheard; ud += v.p->observer().n_uh_doubt; ul += v.p->observer().n_uh_late; }   // v48 (5c.15): over every node
                 r.measures.pop_back(); r.measures += fmt(", \"unheard_out\": %llu, \"reheard\": %llu, \"unheard_doubt\": %llu, \"uh_late\": %llu}", (unsigned long long) uo, (unsigned long long) rh, (unsigned long long) ud, (unsigned long long) ul); }
               r.measures.pop_back(); r.measures += fmt(", \"gone_trace_split\": [%d, %d, %d, %d, %d, %d, %d, %d], \"gone_trace_after\": [%d, %d, %d, %d, %d, %d, %d, %d]}", gt_s[0], gt_s[1], gt_s[2], gt_s[3], gt_s[4], gt_s[5], gt_s[6], gt_s[7], gt_a[0], gt_a[1], gt_a[2], gt_a[3], gt_a[4], gt_a[5], gt_a[6], gt_a[7]); }   // (v43b: the gone ranked)   // (v41b: traced)   // (v39c)   // (v36: the reasons, reported)   // (v35: the last four, reported)
    else { r.rule = "10% leave and 10% arrive a minute (70% of the leaves a goodbye): the head's view right within 5 s in >= 99% of its minutes; decision 152: the oracle's last by each source's own record, a joiner from its first session up; decision 154: a member demanded only after it stood 5 s in the truth's TOP (sampled each second, intersected); decision 202 (3): that TOP over every online member that published, the member's card out 5 s";
           r.pass = right * 100 >= 99 * checks; r.measures = fmt("{\"head_minutes\": %d, \"right\": %d, \"gone_trace\": [%d, %d, %d, %d, %d, %d, %d, %d]}", checks, right, gt_d[0], gt_d[1], gt_d[2], gt_d[3], gt_d[4], gt_d[5], gt_d[6], gt_d[7]);
           { uint64_t uo = 0, rh = 0, ud = 0, ul = 0; for (auto & v : E.vn) { uo += v.p->observer().n_unheard; rh += v.p->observer().n_reheard; ud += v.p->observer().n_uh_doubt; ul += v.p->observer().n_uh_late; }   // v48b (5c.15): over every node, as P44's
             r.measures.pop_back(); r.measures += fmt(", \"unheard_out\": %llu, \"reheard\": %llu, \"unheard_doubt\": %llu, \"uh_late\": %llu}", (unsigned long long) uo, (unsigned long long) rh, (unsigned long long) ud, (unsigned long long) ul); }   // (v43b: gone_trace)
           r.measures.pop_back(); r.measures += fmt(", \"why_gone_ranked\": %d, \"why_absent\": %d, \"why_unranked\": %d, \"wrong_by\": {\"g\": %d, \"a\": %d, \"ga\": %d, \"u\": %d, \"gu\": %d, \"au\": %d, \"gau\": %d}, \"absent_by\": {\"alive_src\": %d, \"gone_src\": %d, \"unknown\": %d, \"alive_src_no_card\": %d, \"alive_src_card\": %d}, \"absent_trace\": [%d, %d, %d, %d, %d, %d], \"absent_young60\": %d}",   // v48d (round 823, tests owed 308): read only
                                            d06.why[0], d06.why[1], d06.why[2], d06.wrong[1], d06.wrong[2], d06.wrong[3], d06.wrong[4], d06.wrong[5], d06.wrong[6], d06.wrong[7], d06.cls[0], d06.cls[1], d06.cls[2], d06.cls[5], d06.cls[6],
                                            d06.tr[0], d06.tr[1], d06.tr[2], d06.tr[3], d06.tr[4], d06.tr[5], d06.young_abs); }
    return done(E, r);
}
// D-07 and D-07n: a node with no cache joins its swarm by the DHT
static Res join_case(const Opt & o, bool hard) {
    Opt oo = o; if (hard) { oo.c_open = 0; oo.c_cone = 50; oo.c_strict = 50; }
    Emu E(oo, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), T = def(o.trials, 100);
    E.dht_on = true; E.dht.paths = o.dht_paths; E.dht.density = !o.no_density;
    { HostileSw dh = parse_hostile(o.dht_hostile); std::vector<uint64_t> tg; const uint32_t day = (uint32_t) (NodeConf().unix0 / 86400.0);   // 'near' grinds at block 0's points of every region (and region 0)
      if (!dh.kind.empty()) for (int rg = 0; rg <= o.regions; rg++) for (int i = 1; i <= dirmeet::POINTS; i++) tg.push_back(be64(dirmeet::meet_key(emu_blk(0).substr(0, 16), 0, 0, (uint16_t) (rg == o.regions ? 0 : 13 + rg), day, (uint8_t) i)));
      E.dht.build(def(o.dht_nodes, 2000), o.seed, dh.kind, dh.share, tg); }
    World w = make_swarm(E, 0, S, 0, 0, hs);   // (its open members are reachable: they announce; 03.5)
    if (hard) {   // M1's helper (v11, directory-spec 5.1c): an `open` device holding the previous block (its member node of block 1) whose observer core of block 0 helps the thin swarm (a member node of block 1 never held block 0's cards since 03.6)
        const int d = E.add_dev(OPEN); NodeConf c1; c1.block = 1; c1.reachable = true; const int m1 = E.add_node(d, c1); E.at(5, [&E, m1] { E.publish(m1); });
        NodeConf c; c.block = 0; c.member = false; c.reachable = true; c.thin_helper = true; const int i = E.add_node(d, c, true);
        for (int k = 0; k < 8; k++) E.vn[i].p->contact(E.vn[w.members[E.rng.below(w.members.size())]].key); E.at(5, [&E, i] { E.vn[i].p->want(E.ts(), 0, 3); E.drain(i); });
    }
    std::map<int, double> t_join, t_start;
    E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_JOINED && t_start.count(i) && !t_join.count(i)) t_join[i] = e.t; };
    // v14 (decision 154 (4)): D-07's cone or strict newcomer counts from its first session to a member's device being up (the
    // earliest made after it came online; none in 60 s a fail), that opening reported and <= 11.2's 20 s, as D-01 (decision 150)
    std::map<int, int> node_of_dev; std::set<int> mdev; std::map<int, double> ref, opening; for (int i : w.members) mdev.insert(E.vn[(size_t) i].dev);
    if (!hard) E.on_open = [&E, &node_of_dev, &mdev, &t_start, &ref, &opening](int da, int db, int64_t ready) {
        for (int x : { da, db }) { const int y = x == da ? db : da; auto it = node_of_dev.find(x); if (it == node_of_dev.end() || !mdev.count(y) || E.dev[(size_t) x].cls == OPEN || !t_start.count(it->second)) continue;
            const double r = ready / 1e6; auto f = ref.find(it->second); if (f == ref.end() || r < f->second) { ref[it->second] = r; opening[it->second] = r - E.ts(); } } };
    for (int k = 0; k < T; k++) {
        const int d = E.add_dev(-1); E.go_off(d, false); NodeConf c; c.block = 0; const int i = E.add_node(d, c); node_of_dev[d] = i;
        E.at(60.0 + 3.0 * k, [&E, &t_start, d, i] { t_start[i] = E.ts(); E.go_on(d); });
    }
    E.run_until(60.0 + 3.0 * T + 40);
    const double lim = hard ? 30.0 : 10.0; int ok = 0, ok60 = 0, n_open = 0, n_late = 0; std::vector<double> lat, op, up;
    for (auto & s : t_start) { auto j = t_join.find(s.first); double from = s.second;
        if (!hard && E.dev[(size_t) E.vn[(size_t) s.first].dev].cls != OPEN) { auto f = ref.find(s.first);
            if (f == ref.end() || f->second > s.second + 60.0) { from = 1e18; op.push_back(1e9); n_late++; up.push_back(1e9); }
            else { from = f->second; const double x = opening[s.first]; op.push_back(x); n_late += x > 20.0; up.push_back(f->second - s.second); } }
        else if (!hard) n_open++;
        const double d = j == t_join.end() || from >= 1e17 ? 1e9 : j->second - from; lat.push_back(d); ok += d <= lim; ok60 += d <= 60.0; }
    Res r; r.rule = hard ? "decision 150: every holder cone or strict, one open holder of the previous block observing: a newcomer with no cache (cone or strict) joins <= 30 s in 95 of 100, every one <= 60 s (its first relayed opening may fail once and take a second)"
                         : "a node with no cache, the fake DHT only, open holders present: its swarm joined (one live neighbour) <= 10 s, 99 of 100; decision 154: a cone or strict newcomer from its first session to a member up (that opening <= 11.2's 20 s), an open one from its start";
    if (hard) { r.pass = ok * 100 >= 95 * T && ok60 == T; r.measures = fmt("{\"trials\": %d, \"joined_in_time\": %d, \"joined_in_60s\": %d, \"p50_s\": %.2f, \"p95_s\": %.2f, \"max_s\": %.2f}", T, ok, ok60, pct(lat, 0.5), pct(lat, 0.95), pct(lat, 1.0)); }
    else { r.pass = ok * 100 >= 99 * T && n_late == 0; r.measures = fmt("{\"trials\": %d, \"joined_in_time\": %d, \"p50_s\": %.2f, \"p95_s\": %.2f, \"max_s\": %.2f, \"open_newcomers\": %d, \"opening_p50_s\": %.3f, \"opening_p95_s\": %.3f, \"opening_max_s\": %.3f, \"openings_over_20s\": %d, \"start_to_session_p50_s\": %.3f, \"start_to_session_max_s\": %.3f}",
        T, ok, pct(lat, 0.5), pct(lat, 0.95), pct(lat, 1.0), n_open, pct(op, 0.5), pct(op, 0.95), pct(op, 1.0), n_late, pct(up, 0.5), pct(up, 1.0)); }
    return done(E, r);
}
static Res c_i2(const Opt & o) {   // DIR-I2 and DIR-I29: a device in k swarms of S with X observer subscriptions; and one swarm of 2,000
    Res all; all.pass = true; std::string m = "{";
    struct Sub { const char * name; int S, k; };
    const Sub subs[2] = { { "four_swarms", def(o.nodes, 600), 4 }, { "one_swarm", 2000, 1 } };
    for (int sI = 0; sI < 2; sI++) {
        const Sub & sb = subs[sI]; const int X = 6, H = X * sb.S / 3;
        const double est = (double) sb.k * ((double) sb.S * sb.S + (double) H * 150.0);   // v5 (03.8): every member holds its block; a head ~150 cards a block (P, its sources, a draw)
        if (est > o.max_cards) { all.pass = false; m += fmt("%s\"%s\": {\"not_run\": \"the memory guard: about %.0f cards would be held (--max-cards %.0f)\"}", sI ? ", " : "", sb.name, est, o.max_cards); continue; }
        Emu E(o, o.seed + sI); const double mins = o.minutes > 0 ? o.minutes : 60;
        std::vector<int> mdev, hdev; std::vector<std::vector<int>> members(sb.k);
        for (int j = 0; j < sb.S; j++) { const int d = E.add_dev(-1); mdev.push_back(d); for (int b = 0; b < sb.k; b++) { NodeConf c; c.block = (uint16_t) b; c.reachable = E.dev[d].cls == OPEN; members[b].push_back(E.add_node(d, c)); } }
        for (int b = 0; b < sb.k; b++) for (int i : members[b]) for (int q = 0; q < 8; q++) E.vn[i].p->contact(E.vn[members[b][E.rng.below(sb.S)]].key);
        for (int j = 0; j < sb.S; j++) { const double t = E.rng.range(0, 10); const int d = mdev[j]; E.at(t, [&E, d] { for (int i : E.dev[d].nodes) E.publish(i); }); }
        for (int h = 0; h < H; h++) {
            const int d = E.add_dev(-1); hdev.push_back(d);
            for (int b = 0; b < sb.k; b++) { NodeConf c; c.block = (uint16_t) b; c.member = false; const int i = E.add_node(d, c, true);
                for (int q = 0; q < 3; q++) E.vn[i].p->contact(E.vn[members[b][E.rng.below(sb.S)]].key);
                E.at(12.0 + E.rng.range(0, 5), [&E, i, b] { E.vn[i].p->want(E.ts(), (uint16_t) b, 3); E.drain(i); }); }
        }
        for (int j = 0; j < sb.S; j++) { const int d = mdev[j]; for (double t = E.rng.expo(600); t < mins * 60; t += E.rng.expo(600)) E.at(t, [&E, d] { for (int i : E.dev[d].nodes) E.publish(i); }); }   // a change a member every 10 min (9a.2)
        size_t view_max = 0, store_max = 0;
        E.at(mins * 60 - 1, [&E, &view_max, &store_max, &hdev] { for (int d : hdev) { size_t n = 0, m = 0; for (int i : E.dev[d].nodes) { n += E.vn[i].p->head_view().size(); m += E.vn[i].p->view().size(); } view_max = std::max(view_max, n); store_max = std::max(store_max, m); } });   // v5: the written view (DIR-I2's 512), the store beside it
        E.run_until(mins * 60); E.finish();
        auto rate = [&](const std::vector<int> & ds, bool sent, bool busiest) { double s = 0, mx = 0; for (int d : ds) { const double r = (sent ? E.dev[d].sent : E.dev[d].recv) / std::max(1.0, E.dev[d].online_us / 1e6); s += r; mx = std::max(mx, r); } return busiest ? mx : s / std::max<size_t>(1, ds.size()); };
        size_t ses_max = 0; for (auto & d : E.dev) ses_max = std::max(ses_max, d.peers_max);
        const double ms = rate(mdev, true, false), mr = rate(mdev, false, false), bs = rate(mdev, true, true), br = rate(mdev, false, true);
        const bool ok = ms <= 12500 && mr <= 12500 && bs <= 25000 && br <= 25000 && view_max <= 512 && (int) ses_max <= o.n_dir && !E.guard;
        all.pass = all.pass && ok; all.events += E.n_events; all.guard = all.guard || E.guard;
        m += fmt("%s\"%s\": {\"members\": %d, \"swarms\": %d, \"heads\": %d, \"mean_sent_Bps\": %.0f, \"mean_recv_Bps\": %.0f, \"busiest_sent_Bps\": %.0f, \"busiest_recv_Bps\": %.0f, \"head_mean_recv_Bps\": %.0f, \"head_cards_max\": %zu, \"head_store_max\": %zu, \"sessions_max\": %zu, \"pass\": %s, \"trace\": \"%s\"}",
                 sI ? ", " : "", sb.name, sb.S, sb.k, H, ms, mr, bs, br, rate(hdev, false, false), view_max, store_max, ses_max, ok ? "true" : "false", E.trace_hex().c_str());
    }
    all.rule = "DIR-I2: a member's mean sent and received each <= 12,500 B/s, the busiest <= 2x; a head <= 512 cards; DIR-I29: sessions a device <= N_DIR";
    all.measures = m + "}"; return all;
}
// I3 and I3b (03.5, DIR-I3): one swarm's eight daily points (region 13, block 0) with 20% hostile DHT nodes 'near' on all
// eight; its open members announce there (sampled: about 64 a point) by mt-node's client; 300 new heads each look up all
// eight. I3: the density check on (N from targets of their own); I3b: off (predicted to fail, as round 198)
static Res c_i3(const Opt & o, bool dens) {
    Emu E(o, o.seed); HostileSw dh = parse_hostile(o.dht_hostile.empty() ? "near:0.2" : o.dht_hostile); const int S = def(o.nodes, 600), T = def(o.trials, 300);
    const uint32_t day = (uint32_t) (NodeConf().unix0 / 86400.0); std::vector<std::string> pts; std::vector<uint64_t> tg;
    for (int i = 1; i <= dirmeet::POINTS; i++) { pts.push_back(dirmeet::meet_key(emu_blk(0).substr(0, 16), 0, 0, 13, day, (uint8_t) i)); tg.push_back(be64(pts.back())); }
    E.dht_on = true; E.dht.paths = o.dht_paths; E.dht.density = dens && !o.no_density; E.dht.build(def(o.dht_nodes, 10000), o.seed, dh.kind, dh.share, tg);
    std::vector<int> ann; for (int j = 0; j < S; j++) { const int d = E.add_dev(-1); if (E.dev[d].cls != OPEN) continue; NodeConf cf; cf.reachable = true; ann.push_back(E.add_node(d, cf)); }
    const int R = (int) ann.size(); std::set<std::string> hs; std::map<std::string, std::string> net_of; int n_ann = 0;
    for (int i : ann) { const std::string a = E.addr_of(i); hs.insert(a); net_of[a] = std::to_string(E.dev[(size_t) E.vn[(size_t) i].dev].asn);
        for (int p = 0; p < dirmeet::POINTS; p++) if (dirmeet::sampled(dirmeet::key32(E.vn[(size_t) i].key), pts[(size_t) p], R)) { int64_t c = 0; E.dht.announce(a, tg[(size_t) p], 0, E.rng, c, E.vn[(size_t) i].dev); n_ann++; } }
    int ok = 0, never = 0; std::vector<double> found, to_two;
    for (int k = 0; k < T; k++) {
        std::set<std::string> got; std::vector<std::set<std::string>> per((size_t) dirmeet::POINTS);
        for (int p = 0; p < dirmeet::POINTS; p++) { int64_t cost = 0; const auto peers = E.dht.get_peers(tg[(size_t) p], 60000000, E.rng, cost, 1000000 + k);
            for (auto & x : peers) if (hs.count(x)) { got.insert(x); per[(size_t) p].insert(x); } }
        found.push_back((double) got.size()); ok += got.size() >= 8;
        std::vector<int> order; for (int p = 0; p < dirmeet::POINTS; p++) order.push_back(p); for (size_t j = order.size(); j > 1; j--) std::swap(order[j - 1], order[(size_t) E.rng.below(j)]);
        std::set<std::string> nets; int used = 0; for (int p : order) { used++; for (auto & x : per[(size_t) p]) nets.insert(net_of[x]); if (nets.size() >= 2) break; }   // the search's stop: 2 entries from 2 networks
        if (nets.size() >= 2) to_two.push_back(used); else never++;
    }
    Res r; r.rule = dens ? "DIR-I3: >= 8 honest holders over the 8 points in >= 99% of the lookups (3 disjoint paths, the density check with N from targets of its own: directory-spec 5.1)"
                         : "I3b: as I3 with the density check off: >= 8 honest holders in >= 99% of the lookups (predicted to fail, as round 198)";
    r.pass = ok * 100 >= 99 * T;
    r.measures = fmt("{\"lookups\": %d, \"with_8_honest\": %d, \"announcers\": %d, \"announces\": %d, \"dht_nodes\": %zu, \"paths\": %d, \"density\": %s, \"found_p50\": %.0f, \"found_p5\": %.0f, \"points_to_2_networks_p50\": %.0f, \"points_to_2_networks_p95\": %.0f, \"never_2_networks\": %d, \"suspects_skipped\": %llu, \"dht_lookups\": %llu}",
                     T, ok, R, n_ann, E.dht.ids.size(), E.dht.paths, E.dht.density ? "true" : "false", pct(found, 0.5), pct(found, 0.05), pct(to_two, 0.5), pct(to_two, 0.95), never,
                     (unsigned long long) E.dht.n_suspects, (unsigned long long) E.dht.n_lookups);
    E.n_events = (uint64_t) T; return done(E, r);
}
// WH1 (03.5): a head with no cache and the DHT off: its link partner (a session that stands), a holder, answers WHO: joined <= 2 s
static Res c_wh1(const Opt & o) {
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile); const int S = def(o.nodes, 200), T = def(o.trials, 100);
    World w = make_swarm(E, 0, S, 0, 0, hs);   // the DHT off (dht_on false)
    std::map<int, double> t_join, t_start;
    E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_JOINED && t_start.count(i) && !t_join.count(i)) t_join[i] = e.t; };
    for (int k = 0; k < T; k++) {
        const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true);
        const int partner = w.members[(size_t) E.rng.below(w.members.size())]; E.vn[(size_t) i].p->know(E.vn[(size_t) partner].key); E.pre_session(d, E.vn[(size_t) partner].dev);
        E.at(60.0 + 0.5 * k, [&E, &t_start, i] { t_start[i] = E.ts(); E.vn[(size_t) i].p->want(E.ts(), 0, 3); E.drain(i); });
    }
    E.run_until(60.0 + 0.5 * T + 10);
    int ok = 0; std::vector<double> lat;
    for (auto & s : t_start) { auto j = t_join.find(s.first); const double d = j == t_join.end() ? 1e9 : j->second - s.second; lat.push_back(d); ok += d <= 2.0; }
    Res r; r.rule = "a head with no cache and the DHT off: its link partner, a holder, answers WHO: joined (a card from an entry) <= 2 s, 99 of 100";
    r.pass = ok * 100 >= 99 * T; r.measures = fmt("{\"trials\": %d, \"joined_in_time\": %d, \"p50_s\": %.3f, \"p95_s\": %.3f, \"max_s\": %.3f}", T, ok, pct(lat, 0.5), pct(lat, 0.95), pct(lat, 1.0));
    return done(E, r);
}
static Res c_i3f(const Opt & o) {   // C1: announce-flood:10 and :100, 300 new heads
    Res all; all.pass = true; std::string m = "{"; const int xs[2] = { 10, 100 };
    for (int xi = 0; xi < 2; xi++) {
        Emu E(o, o.seed + xi); const int S = def(o.nodes, 600), T = def(o.trials, 300);
        E.dht_on = true; E.dht.paths = o.dht_paths; E.dht.density = !o.no_density; E.dht.build(def(o.dht_nodes, 2000), o.seed, "", 0, {});
        HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
        std::vector<int> coll; for (int q = 0; q < 3; q++) { const int d = E.add_dev(OPEN); E.dev[d].asn = 1000 + q; NodeConf c; c.block = 0; c.h.hide = true; c.reachable = true; const int i = E.add_node(d, c); coll.push_back(i);
            for (int k = 0; k < 8; k++) E.vn[i].p->contact(E.vn[w.members[E.rng.below(S)]].key); E.at(1, [&E, i] { E.publish(i); }); }
        // the colluders' identities: each an alias of one of three hostile nodes (valid cards, 0 days old: C2 d), an address of its own
        for (int a = 0; a < 2000; a++) { char k[24]; snprintf(k, sizeof k, "f%014x", a); E.by_key[k] = coll[a % 3]; E.hostile_keys.insert(k); E.dht.flood_keys.push_back(std::to_string(1000 + a % 3) + "|" + k); }
        E.dht.flood_x = xs[xi];
        std::vector<int> heads;
        for (int k = 0; k < T; k++) { const int d = E.add_dev(-1); E.go_off(d, false); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true); heads.push_back(i);
            E.at(120.0 + 1.0 * k, [&E, i, d] { E.vn[i].p->want(E.ts(), 0, 3); E.go_on(d); }); }
        std::map<int, std::pair<bool, int>> res;
        for (int k = 0; k < T; k++) { const int i = heads[k]; E.at(120.0 + 1.0 * k + 30, [&E, &res, i] {
            const auto c = E.vn[i].p->sources(); bool honest_src = false; for (auto & k : c) if (!k.empty() && !E.hostile_keys.count(k)) honest_src = true;   // v5: the Observer's sources
            int hv = 0; for (auto & k : E.vn[i].p->head_view()) if (!E.hostile_keys.count(k)) hv++; res[i] = { honest_src, hv }; }); }
        E.run_until(120.0 + T + 31); E.finish();
        int src_ok = 0, view_ok = 0; for (auto & kv : res) { src_ok += kv.second.first; view_ok += kv.second.second >= 8; }
        const bool ok = src_ok * 100 >= 99 * T && view_ok * 100 >= 99 * T; all.pass = all.pass && ok; all.events += E.n_events; all.guard = all.guard || E.guard;
        m += fmt("%s\"flood_%d\": {\"heads\": %d, \"honest_source\": %d, \"view_8_honest\": %d, \"pass\": %s, \"trace\": \"%s\"}", xi ? ", " : "", xs[xi], T, src_ok, view_ok, ok ? "true" : "false", E.trace_hex().c_str());
    }
    all.rule = "announce-flood x10 and x100: each new head's three sources hold >= 1 honest member, and its view >= 8 honest cards, in >= 99% of the heads"; all.measures = m + "}"; return all;
}
static Res c_i5(const Opt & o) {   // DIR-I5: each ASN label down in turn
    Emu E(o, o.seed); const int S = def(o.nodes, 600), B = 12, A = o.asn > 0 ? o.asn : 20; std::vector<std::vector<int>> mem(B); std::vector<int> heads;
    for (int j = 0; j < S; j++) { const int d = E.add_dev(-1); E.dev[d].asn = (int) E.rng.below(A); NodeConf c; c.block = (uint16_t) (j % B); c.reachable = E.dev[d].cls == OPEN; mem[j % B].push_back(E.add_node(d, c)); }
    for (int b = 0; b < B; b++) for (int i : mem[b]) for (int k = 0; k < 8; k++) E.vn[i].p->contact(E.vn[mem[b][E.rng.below(mem[b].size())]].key);
    for (int b = 0; b < B; b++) for (int i : mem[b]) E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); });
    for (int b = 0; b < B; b++) { const int d = E.add_dev(-1); E.dev[d].asn = -1; NodeConf c; c.block = (uint16_t) b; c.member = false; const int i = E.add_node(d, c, true); heads.push_back(i);
        for (int k = 0; k < 3; k++) E.vn[i].p->contact(E.vn[mem[b][E.rng.below(mem[b].size())]].key); E.at(12, [&E, i, b] { E.vn[i].p->want(E.ts(), (uint16_t) b, 3); E.drain(i); }); }
    int kept = 0, dropped = 0;
    for (int a = 0; a < A; a++) {
        const double t0 = 60.0 + 60.0 * a;
        E.at(t0, [&E, a] { for (size_t d = 0; d < E.dev.size(); d++) if (E.dev[d].asn == a) E.go_off((int) d, false); });
        E.at(t0 + 20, [&E, &mem, &kept, B] { bool all = true; for (int b = 0; b < B; b++) { bool any = false; for (int i : mem[b]) any = any || E.dev[E.vn[i].dev].online; all = all && any; } kept += all; });
        E.at(t0 + 30, [&E, &mem, &heads, &dropped, a, B] { bool ok = true; for (int b = 0; b < B; b++) { const auto P = E.vn[heads[b]].p->ranked();   // v12 (round 328): its ranked set (5c: the head's view), not its store (a source's or a spare's card is held, never ranked)
            for (int i : mem[b]) if (E.dev[E.vn[i].dev].asn == a && std::find(P.begin(), P.end(), E.vn[i].key) != P.end()) ok = false; } dropped += ok; });
        E.at(t0 + 40, [&E, a] { for (size_t d = 0; d < E.dev.size(); d++) if (E.dev[d].asn == a) E.go_on((int) d); });
    }
    E.run_until(60.0 + 60.0 * A + 5);
    Res r; r.rule = "DIR-I5: with any one ASN down every block keeps an online holder; the head's view (its ranked set, 5c) drops the downed ASN's members <= 30 s";
    r.pass = kept == A && dropped == A; r.measures = fmt("{\"asns\": %d, \"blocks_kept\": %d, \"views_dropped_in_30s\": %d}", A, kept, dropped); return done(E, r);
}


// ---------------------------------------------------------------- 03.6's cases (directory-spec 5a): a swarm's membership
static bool is_dead_at(Emu & E, int ob, int x) { return E.vn[(size_t) ob].p->swarm().state_of(E.vn[(size_t) x].key) == swarm::M_DEAD; }
// SW1 (20% liar-suspect) and SW2 (5% slow members): false DEADs of honest online members, seen by 50 honest observers every 2 s
static Res c_sw_false(const Opt & o, bool slow_case) {
    Opt oo = o; if (slow_case && oo.slow <= 0) oo.slow = 0.05;
    Emu E(oo, o.seed); HostileSw hs = slow_case ? HostileSw() : parse_hostile(o.hostile.empty() ? "liar-suspect:0.2" : o.hostile);
    const int S = def(o.nodes, 600); const double mins = o.minutes > 0 ? o.minutes : 60, warm = 120;
    World w = make_swarm(E, 0, S, 0, 0, hs);
    std::vector<int> honest; for (int i : w.members) if (!E.vn[(size_t) i].hostile) honest.push_back(i);
    std::vector<int> obs; for (int k = 0; k < 50 && !honest.empty(); k++) obs.push_back(honest[(size_t) E.rng.below(honest.size())]);
    std::map<int, double> down; int episodes = 0, ep_slow = 0; double longest = 0;   // (v26: ep_slow, the episodes of slow members, read only)
    // v42b (round 724): a NAMED TEST READ, reported only: with --sw-trace, every honest node's suspicion steps (mt-swarm.h's trace hook)
    // kept in rings and each episode of 20 s or more written with them; no draw, no message, no state of the world touched
    struct TEv { double t; int w; int a, b; std::string ta, tb; };
    const bool trc = !o.sw_trace.empty(); std::map<std::pair<int, int>, std::deque<TEv>> ring; std::map<int, std::set<int>> held_by; std::string dump; int n_dumped = 0;
    std::vector<char> is_obs(E.vn.size(), 0); for (int ob : obs) is_obs[(size_t) ob] = 1;
    auto kidx = [&E](const std::string & k) { auto it = E.by_key.find(k); return it == E.by_key.end() ? -1 : it->second; };
    if (trc) for (int i : honest) E.vn[(size_t) i].p->swarm().set_trace([&E, &ring, &is_obs, kidx, i](double t, int w, const std::string & s, const std::string & a, const std::string & b) {
        const int si = kidx(s); if (si < 0 || E.vn[(size_t) si].hostile) return; const bool self = si == i;   // (the subject's own steps 30-34; 35 and 36 on either side)
        if ((w >= 30 && w < 35 && !self) || (!self && !is_obs[(size_t) i])) return;
        TEv v; v.t = t; v.w = w; v.a = kidx(a); v.b = kidx(b); if (v.a < 0) v.ta = a; if (v.b < 0) v.tb = b;
        auto & q = ring[{ i, si }]; q.push_back(v); while (q.size() > (self ? 256u : 64u)) q.pop_front(); });
    auto nm = [&E](int k, const std::string & tx) { if (k < 0) return tx.empty() ? std::string("-") : tx; return std::to_string(k) + (E.vn[(size_t) k].hostile ? "L" : ""); };
    auto cls = [&E](int i) { const int c = E.dev[(size_t) E.vn[(size_t) i].dev].cls; return c == OPEN ? "open" : c == CONE ? "cone" : "strict"; };
    auto ep_out = [&](int x, double t0, double t1, bool open) {   // (v42b) one episode, both sides' steps from t0 - 60 to t1
        if (t1 - t0 < 20) return; n_dumped++; int lv = 0; for (auto & k : E.vn[(size_t) x].p->swarm().active()) { const int j = kidx(k); if (j >= 0 && E.vn[(size_t) j].hostile) lv++; }
        dump += fmt("EP x=%d %s start=%.1f len=%.1f open=%d active=%zu liars=%d holders=", x, cls(x), t0, t1 - t0, open ? 1 : 0, E.vn[(size_t) x].p->swarm().active_n(), lv);
        for (int ob : held_by[x]) dump += fmt("%d(%s) ", ob, cls(ob)); dump += "\n";
        auto rows = [&](int h, const char * who) { auto it = ring.find({ h, x }); if (it == ring.end()) return; for (auto & v : it->second) if (v.t >= t0 - 60 && v.t <= t1 + 2)
            dump += fmt("  %s %.3f w%d a=%s b=%s\n", who, v.t, v.w, nm(v.a, v.ta).c_str(), nm(v.b, v.tb).c_str()); };
        rows(x, "X"); for (int ob : held_by[x]) rows(ob, ("O" + std::to_string(ob)).c_str()); held_by.erase(x); };
    for (double t = warm; t < mins * 60; t += 2) E.at(t, [&E, &honest, &obs, &down, &episodes, &ep_slow, &longest, trc, &held_by, &ep_out] {
        for (int x : honest) { bool dead = false; for (int ob : obs) if (ob != x && is_dead_at(E, ob, x)) { dead = true; break; }
            if (trc && dead) for (int ob : obs) if (ob != x && is_dead_at(E, ob, x)) held_by[x].insert(ob);   // (v42b: every observer holding it DEAD)
            auto it = down.find(x);
            if (dead && it == down.end()) { down[x] = E.ts(); episodes++; if (E.dev[(size_t) E.vn[(size_t) x].dev].slow) ep_slow++; } else if (dead) longest = std::max(longest, E.ts() - it->second); else if (it != down.end()) { if (trc) ep_out(x, it->second, E.ts(), false); down.erase(it); } } });
    E.run_until(mins * 60); E.finish();
    if (trc) { for (auto & kv : down) ep_out(kv.first, kv.second, E.ts(), true);
        FILE * tf = fopen(o.sw_trace.c_str(), "wb"); if (tf) { fprintf(tf, "# %s seed %llu: %d episodes of 20 s or more\n%s", EMU_VERSION, (unsigned long long) o.seed, n_dumped, dump.c_str()); fclose(tf); } }
    double ms = 0, mr = 0, bs = 0, br = 0, lhm_slow = 0, lhm_rest = 0; int ns = 0, nr = 0;
    for (int i : honest) { const Dev & D = E.dev[(size_t) E.vn[(size_t) i].dev]; const double on = std::max(1.0, D.online_us / 1e6), a = D.sent / on, b = D.recv / on; ms += a; mr += b; bs = std::max(bs, a); br = std::max(br, b);
        if (D.slow) { lhm_slow += E.vn[(size_t) i].p->swarm().lhm(); ns++; } else { lhm_rest += E.vn[(size_t) i].p->swarm().lhm(); nr++; } }
    ms /= std::max<size_t>(1, honest.size()); mr /= std::max<size_t>(1, honest.size());
    const double per_hour = episodes * 3600.0 / std::max(1.0, mins * 60 - warm);
    Res r;
    if (slow_case) { r.rule = "SW2: 5% of the members 2 s slow: false DEADs of honest members <= 1 an hour (their LHM rises)"; r.pass = per_hour <= 1.0 && !E.guard; }
    else { r.rule = "SW1: 20% liar-suspect: no honest member DEAD at an honest member for more than 30 s; false DEADs <= 5 an hour; DIR-I2 at every member (mean <= 12,500 B/s each way, the busiest <= 2x)";
           r.pass = longest <= 30 && per_hour <= 5 && ms <= 12500 && mr <= 12500 && bs <= 25000 && br <= 25000 && !E.guard; }
    r.measures = fmt("{\"members\": %d, \"honest\": %zu, \"false_dead_episodes\": %d, \"false_dead_episodes_slow\": %d, \"false_dead_per_hour\": %.2f, \"longest_dead_s\": %.1f, \"mean_sent_Bps\": %.0f, \"mean_recv_Bps\": %.0f, \"busiest_sent_Bps\": %.0f, \"busiest_recv_Bps\": %.0f, \"lhm_slow_mean\": %.2f, \"lhm_rest_mean\": %.2f}",
                     S, honest.size(), episodes, ep_slow, per_hour, longest, ms, mr, bs, br, ns ? lhm_slow / ns : 0.0, nr ? lhm_rest / nr : 0.0);
    return done(E, r);
}
// SW4: 50 hostile JOINs in a minute at one contact (10 nodes in 3 networks, five a minute each): its view keeps >= 3 honest neighbours, never two of one network
static Res c_sw4(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    const int c = w.members[0];
    for (int k = 0; k < 10; k++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 1000 + k % 3; NodeConf cf; cf.block = 0; cf.h.join_flood = true; const int i = E.add_node(d, cf);
        E.vn[(size_t) i].p->contact(E.vn[(size_t) c].key); E.go_off(d, false); E.at(120.0 + 1.2 * k, [&E, d] { E.go_on(d); }); }
    int checks = 0, ok = 0, two = 0, min_h = 99;
    for (double t = 121; t <= 240; t += 1) E.at(t, [&E, &checks, &ok, &two, &min_h, c] {
        checks++; int h = 0; std::map<std::string, int> nets; bool dup = false;
        for (auto & k : E.vn[(size_t) c].p->swarm().active()) { auto it = E.by_key.find(k); if (it == E.by_key.end()) continue; if (!E.vn[(size_t) it->second].hostile) h++; if (++nets[std::to_string(E.dev[(size_t) E.vn[(size_t) it->second].dev].asn)] > 1) dup = true; }
        min_h = std::min(min_h, h); ok += h >= 3 && !dup; two += dup ? 1 : 0; });
    E.run_until(241);
    Res r; r.rule = "SW4: 50 hostile JOINs in a minute at one contact: its active view keeps >= 3 honest neighbours and never two of one network, every second for 2 minutes";
    r.pass = checks > 0 && ok == checks; r.measures = fmt("{\"checks\": %d, \"right\": %d, \"two_of_one_network\": %d, \"fewest_honest\": %d}", checks, ok, two, min_h);
    return done(E, r);
}
// JG1 (v9.5o, directory-spec 5a.2, DIR-I38): 10 day-join nodes of 3 networks (an observer card: no field 6), each JOINing one
// honest contact every 12 s and NEIGHBORing it high while alone, for 10 minutes, in a swarm of 200 with 5 heads: no honest
// member ever holds one in its active view (checked every second); every honest contact keeps >= 3 honest neighbours at the end
static Res c_jg1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200); HostileSw none; World w = make_swarm(E, 0, S, 0, 5, none);
    std::set<std::string> badk; std::set<int> contacts;
    for (int k = 0; k < 10; k++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 1000 + k % 3; NodeConf cf; cf.block = 0; cf.h.day_join = true; const int i = E.add_node(d, cf); badk.insert(E.vn[(size_t) i].key);
        const int c = w.members[(size_t) E.rng.below(w.members.size())]; contacts.insert(c);
        E.vn[(size_t) i].p->contact(E.vn[(size_t) c].key); E.go_off(d, false); E.at(120.0 + 1.2 * k, [&E, d] { E.go_on(d); }); }
    int checks = 0, held = 0;
    for (double t = 121; t <= 720; t += 1) E.at(t, [&E, &w, &badk, &checks, &held] {
        checks++; for (int i : w.members) for (auto & k : E.vn[(size_t) i].p->swarm().active()) if (badk.count(k)) held++; });
    E.run_until(721);
    int fewest = 99; for (int c : contacts) { int h = 0; for (auto & k : E.vn[(size_t) c].p->swarm().active()) if (!badk.count(k)) h++; fewest = std::min(fewest, h); }
    uint64_t jr = 0, nr = 0; for (int i : w.members) { jr += E.vn[(size_t) i].p->swarm().n_join_refused; nr += E.vn[(size_t) i].p->swarm().n_nb_refused; }
    Res r; r.rule = "JG1: 10 day-join nodes (observer cards) JOIN and NEIGHBOR honest contacts for 10 minutes: no honest member's active view ever holds one; every contact keeps >= 3 honest neighbours";
    r.pass = checks > 0 && held == 0 && fewest >= 3; r.measures = fmt("{\"checks\": %d, \"held_slot_seconds\": %d, \"fewest_honest_at_a_contact\": %d, \"join_refused\": %llu, \"nb_refused\": %llu}", checks, held, fewest, (unsigned long long) jr, (unsigned long long) nr);
    return done(E, r);
}
// BK1 (v9.5o, directory-spec 5b.2, DIR-I39): a swarm of 200 with 5 heads, 5% of its members `other-block` liars (every 10 s
// each GOSSIPs, for 8 keys it holds, a newer card of block 1 to its active view and its observers), 10 minutes: no honest
// member's or head's store ever holds a card of another block, and every honest member's store holds >= 95% of the other
// honest members' cards at every check (every 10 s from 60 s)
static Res c_bk1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 5); HostileSw hs; hs.kind = "other-block"; hs.share = 0.05;
    World w = make_swarm(E, 0, S, 0, H, hs);
    int checks = 0, wrong = 0; double worst = 1.0;
    for (double t = 60; t <= 600; t += 10) E.at(t, [&E, &w, &checks, &wrong, &worst] {
        checks++; std::vector<std::string> honest; for (int i : w.members) if (!E.vn[(size_t) i].hostile) honest.push_back(E.vn[(size_t) i].key);
        for (int i : w.members) { if (E.vn[(size_t) i].hostile) continue; int have = 0; const auto & v = E.vn[(size_t) i].p->view();
            for (auto & kv : v) if (kv.second.block != 0) wrong++;
            for (auto & k : honest) if (k != E.vn[(size_t) i].key && v.count(k)) have++;
            worst = std::min(worst, (double) have / (double) std::max<size_t>(1, honest.size() - 1)); }
        for (int h : w.heads) for (auto & kv : E.vn[(size_t) h].p->view()) if (kv.second.block != 0) wrong++; });
    E.run_until(601);
    uint64_t refused = 0; for (int i : w.members) refused += E.vn[(size_t) i].p->other_block(); for (int h : w.heads) refused += E.vn[(size_t) h].p->other_block();
    Res r; r.rule = "BK1: 5% other-block liars push newer cards of block 1 into swarm 0 for 10 minutes: no honest store ever holds another block's card; every honest member holds >= 95% of the honest cards at every check";
    r.pass = checks > 0 && wrong == 0 && worst >= 0.95 && refused > 0;
    r.measures = fmt("{\"checks\": %d, \"other_block_cards_held\": %d, \"worst_share_held\": %.3f, \"refused\": %llu}", checks, wrong, worst, (unsigned long long) refused);
    return done(E, r);
}
// SW5: X's five neighbours made hostile (they accuse every neighbour, relay nothing): X ALIVE again at every honest member <= 62 s
static Res c_sw5(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), T = def(o.trials, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    struct Tr { int x = -1; double t0 = 0, t_dead = -1, t_back = -1; std::vector<int> liars; };
    std::vector<Tr> tr((size_t) T);
    for (int k = 0; k < T; k++) {
        const double t0 = 120.0 + 200.0 * k;
        E.at(t0, [&E, &w, &tr, k, t0] {
            Tr & r = tr[(size_t) k]; r.t0 = t0;
            for (int tries = 0; tries < 50 && r.x < 0; tries++) { const int c = w.members[(size_t) E.rng.below(w.members.size())]; if (!E.vn[(size_t) c].hostile && E.dev[(size_t) E.vn[(size_t) c].dev].online && E.vn[(size_t) c].p->swarm().active_n() >= 3) r.x = c; }
            if (r.x < 0) return;
            for (auto & kk : E.vn[(size_t) r.x].p->swarm().active()) { auto it = E.by_key.find(kk); if (it == E.by_key.end()) continue; const int l = it->second;
                E.vn[(size_t) l].p->set_swarm_hostile(true, true); E.vn[(size_t) l].hostile = true; E.hostile_keys.insert(kk); r.liars.push_back(l); } });
        for (double t = t0 + 0.5; t <= t0 + 180; t += 0.5) E.at(t, [&E, &w, &tr, k] {
            Tr & r = tr[(size_t) k]; if (r.x < 0 || r.t_back >= 0) return; bool any_dead = false, all_alive = true;
            for (int m : w.members) { if (m == r.x || E.vn[(size_t) m].hostile || !E.dev[(size_t) E.vn[(size_t) m].dev].online) continue; const int st = E.vn[(size_t) m].p->swarm().state_of(E.vn[(size_t) r.x].key);
                if (st == swarm::M_DEAD) any_dead = true; if (st != swarm::M_ALIVE) all_alive = false; }
            if (any_dead && r.t_dead < 0) r.t_dead = E.ts(); if (r.t_dead >= 0 && all_alive) r.t_back = E.ts(); });
        E.at(t0 + 190, [&E, &tr, k] { for (int l : tr[(size_t) k].liars) { E.vn[(size_t) l].p->set_swarm_hostile(false, false); E.vn[(size_t) l].hostile = false; E.hostile_keys.erase(E.vn[(size_t) l].key); } });   // honest again for the next trial
    }
    E.run_until(120.0 + 200.0 * T + 5);
    int n = 0, ok = 0, never_dead = 0; std::vector<double> back;
    for (auto & r : tr) { if (r.x < 0) continue; if (r.t_dead < 0) { never_dead++; continue; } n++; const double b = r.t_back < 0 ? 1e9 : r.t_back - r.t0; back.push_back(b); ok += b <= 62.0; }
    Res r; r.rule = "SW5: X's five neighbours hostile, all accusing it: X ALIVE again at every honest member <= 62 s after the attack began (the self-check's minute)";
    r.pass = n > 0 && ok == n; r.measures = fmt("{\"trials\": %d, \"dead_somewhere\": %d, \"never_dead\": %d, \"back_in_time\": %d, \"back_p50_s\": %.1f, \"back_max_s\": %.1f}", T, n, never_dead, ok, pct(back, 0.5), pct(back, 1.0));
    return done(E, r);
}
// SW6: a crash of a member with three or more neighbours, all honest: DEAD at every member <= 5 s p95 (the buddy probes, C = degree - 1; v13, decision 152: it was 2 s)
static Res c_sw6(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), T = def(o.trials, 50); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    std::map<std::pair<int, std::string>, double> gone;
    E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_CARD_GONE && e.text == "dead") { auto k = std::make_pair(i, e.key); if (!gone.count(k)) gone[k] = e.t; } };
    std::vector<std::pair<int, double>> crashes;
    for (int k = 0; k < T; k++) E.at(120.0 + 6.0 * k, [&E, &w, &crashes] {
        int x = -1; for (int tries = 0; tries < 50 && x < 0; tries++) { const int c = w.members[(size_t) E.rng.below(w.members.size())]; if (E.dev[(size_t) E.vn[(size_t) c].dev].online && E.vn[(size_t) c].p->swarm().active_n() >= 3) x = c; }
        if (x < 0) return; crashes.push_back({ x, E.ts() }); E.go_off(E.vn[(size_t) x].dev, false); });
    E.run_until(120.0 + 6.0 * T + 40);
    std::vector<double> lat;
    for (auto & c : crashes) { double worst = 0;
        for (int m : w.members) { if (m == c.first || !E.dev[(size_t) E.vn[(size_t) m].dev].online) continue; auto g = gone.find({ m, E.vn[(size_t) c.first].key }); const double d = g == gone.end() ? 1e9 : g->second - c.second; worst = std::max(worst, d); }
        lat.push_back(worst); }
    Res r; r.rule = "SW6: a crash of a member whose neighbours are honest: DEAD (its card out) at every online member <= 5 s p95 (decision 152: D-03's crash figure)";
    r.pass = !lat.empty() && pct(lat, 0.95) <= 5.0; r.measures = fmt("{\"crashes\": %zu, \"p50_s\": %.3f, \"p95_s\": %.3f, \"max_s\": %.3f}", lat.size(), pct(lat, 0.5), pct(lat, 0.95), pct(lat, 1.0));
    return done(E, r);
}
// SW7: a node's tick stopped 20 s, as a sleep (it neither ticks nor hears): no SUSPECT from it in its first period after; its incarnation raised by one
static Res c_sw7(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), T = def(o.trials, 10); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    struct Tr { int x = -1; uint32_t inc0 = 0, inc1 = 0; uint64_t s0 = 0, s1 = 0; };
    std::vector<Tr> tr((size_t) T);
    for (int k = 0; k < T; k++) {
        const double t0 = 120.0 + 60.0 * k;
        E.at(t0, [&E, &w, &tr, k, t0] {
            Tr & r = tr[(size_t) k];
            for (int tries = 0; tries < 50 && r.x < 0; tries++) { const int c = w.members[(size_t) E.rng.below(w.members.size())]; if (E.dev[(size_t) E.vn[(size_t) c].dev].online && E.vn[(size_t) c].p->swarm().active_n() >= 1) r.x = c; }
            if (r.x < 0) return; r.inc0 = E.vn[(size_t) r.x].p->swarm().inc(); E.dev[(size_t) E.vn[(size_t) r.x].dev].sleep_until = (int64_t) ((t0 + 20.0) * 1e6); });
        E.at(t0 + 20.0, [&E, &tr, k] { Tr & r = tr[(size_t) k]; if (r.x >= 0) r.s0 = E.vn[(size_t) r.x].p->swarm().n_suspects; });   // (before its first tick after the sleep)
        E.at(t0 + 21.0, [&E, &tr, k] { Tr & r = tr[(size_t) k]; if (r.x < 0) return; r.s1 = E.vn[(size_t) r.x].p->swarm().n_suspects; r.inc1 = E.vn[(size_t) r.x].p->swarm().inc(); });   // its first period (0.5 s, timeout 0.2 s) is over
    }
    E.run_until(120.0 + 60.0 * T + 5);
    int n = 0, ok = 0; for (auto & r : tr) { if (r.x < 0) continue; n++; ok += r.s1 == r.s0 && r.inc1 == r.inc0 + 1; }
    Res r; r.rule = "SW7: a node asleep 20 s: no SUSPECT from it in its first period after; its incarnation raised by one";
    r.pass = n > 0 && ok == n; r.measures = fmt("{\"trials\": %d, \"right\": %d}", n, ok);
    return done(E, r);
}

// ---------------------------------------------------------------- 03.7's cases (directory-spec 5b): cards spread inside a swarm
// SP1 (10% mute) and SP3 (5% loss): 100 trials, one every 6 s from 300 s: an honest online member re-issues its card; 5 s
// later every other honest online member holds it or a newer one (DIR-I17)
static Res c_sp_reach(const Opt & o, bool loss_case) {
    Opt oo = o; if (loss_case && oo.loss <= 0) oo.loss = 0.05;
    Emu E(oo, o.seed); HostileSw hs = loss_case ? parse_hostile(o.hostile) : parse_hostile(o.hostile.empty() ? "mute:0.1" : o.hostile);
    const int S = def(o.nodes, 600), T = def(o.trials, 100);
    World w = make_swarm(E, 0, S, 0, 0, hs);
    std::vector<int> honest; for (int i : w.members) if (!E.vn[(size_t) i].hostile) honest.push_back(i);
    struct Tr { int i = -1; uint64_t seq = 0; double t = 0, last = -1; int missing = -1, n = 0, cut = 0, miss_conn = 0; };   // (v35: cut, miss_conn)
    std::vector<Tr> tr((size_t) T); std::map<std::string, int> track; std::map<std::pair<int, int>, double> got;
    E.on_ev = [&](int n, const DirEvent & e) {
        if (e.kind != EV_CARD_NEW && e.kind != EV_CARD_UPD) return; auto it = track.find(e.key); if (it == track.end()) return;
        const auto & v = E.vn[(size_t) n].p->view(); auto c = v.find(e.key); if (c == v.end() || c->second.seq < tr[(size_t) it->second].seq) return;
        auto k = std::make_pair(it->second, n); if (!got.count(k)) got[k] = e.t; };
    for (int k = 0; k < T; k++) {
        const double t0 = 300.0 + 6.0 * k;
        E.at(t0, [&E, &honest, &tr, &track, k] {
            Tr & r = tr[(size_t) k];
            for (int tries = 0; tries < 50 && r.i < 0; tries++) { const int c = honest[(size_t) E.rng.below(honest.size())]; if (E.dev[(size_t) E.vn[(size_t) c].dev].online && E.ts() - E.vn[(size_t) c].p->own_issued() >= 10.0) r.i = c; }   // (not one that issued in the last 10 s: it would wait)
            if (r.i < 0) return; E.publish(r.i); r.seq = E.vn[(size_t) r.i].p->own_seq(); r.t = E.ts(); track[E.vn[(size_t) r.i].key] = k; });
        E.at(t0 + 5.0, [&E, &honest, &tr, &got, k] {
            Tr & r = tr[(size_t) k]; if (r.i < 0) return; r.missing = 0;
            // v35 (round 702, reported only): DIR-I17's own set: the honest online members connected to the issuer through honest
            // online members over the active views, an edge from either end's view (a NAMED TEST READ: nothing in the world changes)
            auto hon = [&E](int m) { return !E.vn[(size_t) m].hostile && E.dev[(size_t) E.vn[(size_t) m].dev].online; };
            std::map<int, std::vector<int>> adj;
            for (int m : honest) { if (!hon(m)) continue;
                for (auto & kk : E.vn[(size_t) m].p->swarm().active()) { auto it = E.by_key.find(kk); if (it == E.by_key.end() || !hon(it->second)) continue; adj[m].push_back(it->second); adj[it->second].push_back(m); } }
            std::set<int> conn{ r.i }; std::vector<int> stk{ r.i };
            while (!stk.empty()) { const int a = stk.back(); stk.pop_back(); for (int b : adj[a]) if (conn.insert(b).second) stk.push_back(b); }
            for (int m : honest) { if (m == r.i || !E.dev[(size_t) E.vn[(size_t) m].dev].online) continue; r.n++;
                const bool in_set = conn.count(m) > 0; if (!in_set) r.cut++;
                const auto & v = E.vn[(size_t) m].p->view(); auto c = v.find(E.vn[(size_t) r.i].key);
                if (c == v.end() || c->second.seq < r.seq) { r.missing++; if (in_set) r.miss_conn++; } else { auto g = got.find({ k, m }); if (g != got.end()) r.last = std::max(r.last, g->second - r.t); } } });
    }
    E.run_until(300.0 + 6.0 * T + 10);
    int ok = 0, n = 0; std::vector<double> last; for (auto & r : tr) { if (r.missing < 0) continue; n++; ok += r.missing == 0; last.push_back(r.missing == 0 ? r.last : 1e9); }
    int okc = 0; std::vector<double> miss, cut; for (auto & r : tr) { if (r.missing < 0) continue; okc += r.miss_conn == 0; miss.push_back(r.missing); cut.push_back(r.cut); }   // (v35, reported)
    Res r; r.rule = loss_case ? "SP3: 5% loss: every honest member holds a re-issued card <= 5 s after its issue, in >= 99 of 100 cards (DIR-I17)"
                              : "SP1: 10% mute: every honest member holds a re-issued card <= 5 s after its issue, in >= 99 of 100 cards (DIR-I17)";
    r.pass = n > 0 && ok * 100 >= 99 * n;
    r.measures = fmt("{\"cards\": %d, \"reached_all\": %d, \"to_last_p50_s\": %.3f, \"to_last_p95_s\": %.3f, \"to_last_max_s\": %.3f, \"members\": %d, \"spread\": \"%s\", \"reached_connected\": %d, \"missing_p50\": %.0f, \"missing_max\": %.0f, \"cut_off_p50\": %.0f, \"cut_off_max\": %.0f}",
                     n, ok, pct(last, 0.5), pct(last, 0.95), pct(last, 1.0), S, o.sp.plumtree ? "plumtree" : "lazy", okc, pct(miss, 0.5), pct(miss, 1.0), pct(cut, 0.5), pct(cut, 1.0));   // (v35: the last five, reported)
    return done(E, r);
}
// ---------------------------------------------------------------- round 366 (dir-emu v25; directory-spec 11.3's SP3c): crashes under SP3's loss
// The test's read of each node's (subject, accuser) cuts: 5a's others' rule (DIR-I32), mt-swarm.h's private cut_. mt-swarm.h is not
// changed (so mt-node's sources are not): a member pointer taken in an explicit instantiation, where C++ checks no access
// ([temp.explicit]). A NAMED TEST READ: read only, at the case's checks; nothing in the world changes.
namespace cutread {
typedef std::map<std::pair<std::string, std::string>, double> CutMap;
struct Tag { typedef CutMap swarm::Swarm::* type; friend type member(Tag); };
template <typename T, typename T::type M> struct Take { friend typename T::type member(T) { return M; } };
template struct Take<Tag, &swarm::Swarm::cut_>;
static const CutMap & of(swarm::Swarm & s) { return s.*member(Tag()); }
static bool cut(swarm::Swarm & s, const std::string & subj, const std::string & acc, double t) { const CutMap & m = of(s); auto it = m.find(std::make_pair(subj, acc)); return it != m.end() && it->second > t; }
}
static std::string g4(double v) { return v >= 1e9 ? std::string("1e9") : fmt("%.4g", v); }   // a time in the line: "1e9" never (D-03's 1e9)
// SP3c: SP3's world (600 members, 5% loss, no hostile member) and D-03's 10 heads; 30 crashes (no LEAVE) one every 6 s from the 20th
// minute, each of an honest online member with >= 3 neighbours (SW6's draw), each followed 90 s: DEAD (its card out) at every online
// member, and gone at every head that ranked it at its crash, <= 5 s p95 and <= 30 s max (D-03's crash figure, DIR-I1); a crash not so
// within 90 s counts as never (1e9). The members that crash are left out of every other crash's count
static Res c_sp3c(const Opt & o) {
    Opt oo = o; if (oo.loss <= 0) oo.loss = 0.05;
    Emu E(oo, o.seed); HostileSw hs = parse_hostile(o.hostile);
    const int S = def(o.nodes, 600), H = o.heads >= 0 ? o.heads : 10, T = def(o.trials, 30); const double t0 = 60.0 * (o.minutes > 0 ? o.minutes : 20), gap = 6.0, win = 90.0;
    World w = make_swarm(E, 0, S, 0, H, hs);
    struct Cr { int x = -1; double t = 0; int deg = 0, members = 0, cut_nodes = 0, cut_accusers = 0, susp_max = 0; double first_susp = -1; std::set<int> pre; std::vector<int> hold, hold_self, hold_at, heads; };
    std::vector<Cr> cr((size_t) T); std::map<std::string, double> t_crash; std::set<int> victims;
    std::map<std::pair<int, std::string>, double> dead, gone;   // (node, key): its first DEAD (card out) at a member, GONE or LAPSED at a head, after the key's crash
    E.on_ev = [&](int i, const DirEvent & e) {
        auto c = t_crash.find(e.key); if (c == t_crash.end() || e.t < c->second) return; const auto k = std::make_pair(i, e.key);
        if (!E.vn[(size_t) i].head && e.kind == EV_CARD_GONE && e.text == "dead") { if (!dead.count(k)) dead[k] = e.t; }
        else if (E.vn[(size_t) i].head && (e.kind == EV_CARD_GONE || e.kind == EV_LAPSED)) { if (!gone.count(k)) gone[k] = e.t; } };
    auto live = [&E](int m) { return !E.vn[(size_t) m].hostile && E.dev[(size_t) E.vn[(size_t) m].dev].online; };
    auto census = [&E, &w, &live](double t, size_t & pairs, double & per) {   // the distinct (subject, accuser) pairs cut at any online honest member; the cuts a member holds
        std::set<std::pair<std::string, std::string>> u; size_t n = 0, m = 0;
        for (int i : w.members) { if (!live(i)) continue; m++; for (auto & kv : cutread::of(E.vn[(size_t) i].p->swarm())) if (kv.second > t) { u.insert(kv.first); n++; } }
        pairs = u.size(); per = m ? (double) n / (double) m : 0.0; };
    size_t pairs0 = 0, pairs1 = 0; double per0 = 0, per1 = 0;
    for (int k = 0; k < T; k++) {
        const double tc = t0 + gap * k;
        E.at(tc, [&E, &w, &cr, &t_crash, &victims, &live, &census, &pairs0, &per0, k] {
            const double t = E.ts(); if (k == 0) census(t, pairs0, per0);
            int x = -1; for (int tries = 0; tries < 50 && x < 0; tries++) { const int c = w.members[(size_t) E.rng.below(w.members.size())]; if (live(c) && !victims.count(c) && E.vn[(size_t) c].p->swarm().active_n() >= 3) x = c; }
            if (x < 0) return;
            Cr & r = cr[(size_t) k]; r.x = x; r.t = t; r.deg = (int) E.vn[(size_t) x].p->swarm().active_n(); const std::string X = E.vn[(size_t) x].key; std::set<std::string> accs;
            for (int m : w.members) { if (m == x || !live(m)) continue; swarm::Swarm & sw = E.vn[(size_t) m].p->swarm(); r.members++;
                const int st = sw.state_of(X); if (st == swarm::M_DEAD || st == swarm::M_LEFT) r.pre.insert(m);
                if (sw.holds_ticket(X)) { r.hold.push_back(m); r.hold_self.push_back(cutread::cut(sw, X, E.vn[(size_t) m].key, t) ? 1 : 0); }
                const auto & cm = cutread::of(sw); bool any = false;
                for (auto it = cm.lower_bound(std::make_pair(X, std::string())); it != cm.end() && it->first.first == X; ++it) if (it->second > t) { any = true; accs.insert(it->first.second); }
                r.cut_nodes += any ? 1 : 0; }
            for (int h : r.hold) { int n = 0; for (int m : w.members) if (m != x && live(m) && cutread::cut(E.vn[(size_t) m].p->swarm(), X, E.vn[(size_t) h].key, t)) n++; r.hold_at.push_back(n); }
            r.cut_accusers = (int) accs.size();
            for (int h : w.heads) { const auto P = E.vn[(size_t) h].p->ranked(); if (std::find(P.begin(), P.end(), X) != P.end()) r.heads.push_back(h); }
            victims.insert(x); t_crash[X] = t; E.go_off(E.vn[(size_t) x].dev, false); });
        for (double s = 1; s <= win; s += 1) E.at(tc + s, [&E, &w, &cr, &live, k, s] {   // each second: the online members holding X SUSPECT or DEAD
            Cr & r = cr[(size_t) k]; if (r.x < 0) return; const std::string & X = E.vn[(size_t) r.x].key; int n = 0;
            for (int m : w.members) { if (m == r.x || !live(m)) continue; const int st = E.vn[(size_t) m].p->swarm().state_of(X); if (st == swarm::M_SUSPECT || st == swarm::M_DEAD) n++; }
            if (n > 0 && r.first_susp < 0) r.first_susp = s; r.susp_max = std::max(r.susp_max, n); });
    }
    E.run_until(t0 + gap * (T - 1) + win + 0.5); census(E.ts(), pairs1, per1); E.finish();
    std::vector<double> lm, lh, lht; int n = 0, never_m = 0, never_h = 0, never_ht = 0, never_susp = 0, all_self = 0, some_self = 0, hold_n = 0, self_n = 0, pre_n = 0;
    FILE * cf = o.crash_log.empty() ? nullptr : fopen(o.crash_log.c_str(), "ab");
    for (int k = 0; k < T; k++) {
        const Cr & r = cr[(size_t) k]; if (r.x < 0) continue; n++; const std::string & X = E.vn[(size_t) r.x].key;
        auto at = [&](int m) { if (r.pre.count(m)) return 0.0; auto it = dead.find(std::make_pair(m, X)); const double dd = it == dead.end() ? 1e9 : it->second - r.t; return dd > win ? 1e9 : dd; };
        double wm = 0; for (int m : w.members) { if (m == r.x || victims.count(m) || E.vn[(size_t) m].hostile || !E.dev[(size_t) E.vn[(size_t) m].dev].online) continue; wm = std::max(wm, at(m)); }
        lm.push_back(wm); never_m += wm >= 1e9 ? 1 : 0;
        double wh = 0; int hsc = 0; std::string hl;
        for (size_t j = 0; j < r.hold.size(); j++) { const int m = r.hold[j]; const bool later = victims.count(m) > 0; const double dd = at(m); hsc += r.hold_self[j];
            if (!later) wh = std::max(wh, dd); hl += fmt("%s[%s, %d, %d, %d]", hl.empty() ? "" : ", ", g4(dd).c_str(), r.hold_self[j], r.hold_at[j], later ? 1 : 0); }
        if (!r.hold.empty()) { lh.push_back(wh); never_h += wh >= 1e9 ? 1 : 0; }
        hold_n += (int) r.hold.size(); self_n += hsc; all_self += !r.hold.empty() && hsc == (int) r.hold.size() ? 1 : 0; some_self += hsc > 0 ? 1 : 0; pre_n += (int) r.pre.size(); never_susp += r.first_susp < 0 ? 1 : 0;
        std::string tl; for (int h : r.heads) { auto it = gone.find(std::make_pair(h, X)); double dd = it == gone.end() ? 1e9 : it->second - r.t; if (dd > win) dd = 1e9; lht.push_back(dd); never_ht += dd >= 1e9 ? 1 : 0; tl += (tl.empty() ? "" : ", ") + g4(dd); }
        if (cf) { std::string L = fmt("{\"case\": \"SP3c\", \"seed\": %llu, \"k\": %d, \"t\": %.3f, \"x\": \"%s\", \"degree\": %d, \"members\": %d, \"held_dead_before\": %zu, \"members_s\": %s, \"holders\": %zu, \"holders_s\": %s, \"holders_self_cut\": %d, ",
                (unsigned long long) o.seed, k, r.t, X.c_str(), r.deg, r.members, r.pre.size(), g4(wm).c_str(), r.hold.size(), r.hold.empty() ? "null" : g4(wh).c_str(), hsc);
            L += "\"holder_s_selfcut_cutat_crashedlater\": [" + hl + "], ";
            L += fmt("\"members_holding_a_cut_about_x\": %d, \"accusers_cut_about_x\": %d, \"first_suspect_s\": %.0f, \"most_suspecting\": %d, ", r.cut_nodes, r.cut_accusers, r.first_susp, r.susp_max);
            L += "\"heads_s\": [" + tl + "]}\n"; fputs(L.c_str(), cf); }
    }
    uint64_t sus = 0, ref = 0, drp = 0; double ms = 0, bs = 0; size_t nh = 0;
    for (int i : w.members) { if (E.vn[(size_t) i].hostile || victims.count(i)) continue; swarm::Swarm & sw = E.vn[(size_t) i].p->swarm(); sus += sw.n_suspects; ref += sw.n_refuted; drp += sw.n_dropped;
        const Dev & D = E.dev[(size_t) E.vn[(size_t) i].dev]; const double on = std::max(1.0, D.online_us / 1e6), a = D.sent / on; ms += a; bs = std::max(bs, a); nh++; }
    ms /= (double) std::max<size_t>(1, nh);
    const bool mem_ok = !lm.empty() && pct(lm, 0.95) <= 5.0 && pct(lm, 1.0) <= 30.0, head_ok = lht.empty() || (pct(lht, 0.95) <= 5.0 && pct(lht, 1.0) <= 30.0);
    Res r; r.rule = "SP3c: 5% loss, crashes from the 20th minute: DEAD at every online member and gone at every head that ranked it <= 5 s p95, <= 30 s max (D-03, DIR-I1; 90 s: never)";
    r.pass = mem_ok && head_ok && !E.guard;
    r.measures = fmt("{\"crashes\": %d, \"members_p50_s\": %s, \"members_p95_s\": %s, \"members_max_s\": %s, \"members_never\": %d, \"holders_p95_s\": %s, \"holders_never\": %d, \"head_trials\": %zu, \"heads_p95_s\": %s, \"heads_never\": %d, \"never_suspected\": %d, \"holders\": %d, \"holders_self_cut\": %d, \"every_holder_self_cut\": %d, \"cut_pairs_first\": %zu, \"cut_pairs_end\": %zu, \"sent_Bps\": %.0f}",
        n, g4(pct(lm, 0.5)).c_str(), g4(pct(lm, 0.95)).c_str(), g4(pct(lm, 1.0)).c_str(), never_m, g4(pct(lh, 0.95)).c_str(), never_h, lht.size(), g4(pct(lht, 0.95)).c_str(), never_ht, never_susp, hold_n, self_n, all_self, pairs0, pairs1, ms);
    if (cf) { fputs(fmt("{\"case\": \"SP3c\", \"seed\": %llu, \"summary\": true, \"crashes\": %d, \"members_p50_s\": %s, \"members_p95_s\": %s, \"members_max_s\": %s, \"members_never\": %d, \"holders_p50_s\": %s, \"holders_p95_s\": %s, \"holders_max_s\": %s, \"holders_never\": %d, \"head_trials\": %zu, \"heads_p50_s\": %s, \"heads_p95_s\": %s, \"heads_max_s\": %s, \"heads_never\": %d, \"never_suspected\": %d, "
                        "\"holders\": %d, \"holders_self_cut\": %d, \"every_holder_self_cut\": %d, \"some_holder_self_cut\": %d, \"held_dead_before\": %d, \"cut_pairs_first\": %zu, \"cuts_a_member_first\": %.2f, \"cut_pairs_end\": %zu, \"cuts_a_member_end\": %.2f, \"suspects_made\": %llu, \"refuted\": %llu, \"dropped\": %llu, \"mean_sent_Bps\": %.0f, \"busiest_sent_Bps\": %.0f, \"members\": %d, \"heads\": %d, \"first_crash_s\": %.0f, \"loss\": %g, \"pass\": %s}\n",
                        (unsigned long long) o.seed, n, g4(pct(lm, 0.5)).c_str(), g4(pct(lm, 0.95)).c_str(), g4(pct(lm, 1.0)).c_str(), never_m, g4(pct(lh, 0.5)).c_str(), g4(pct(lh, 0.95)).c_str(), g4(pct(lh, 1.0)).c_str(), never_h, lht.size(), g4(pct(lht, 0.5)).c_str(), g4(pct(lht, 0.95)).c_str(), g4(pct(lht, 1.0)).c_str(), never_ht, never_susp,
                        hold_n, self_n, all_self, some_self, pre_n, pairs0, per0, pairs1, per1, (unsigned long long) sus, (unsigned long long) ref, (unsigned long long) drp, ms, bs, S, H, t0, oo.loss, r.pass ? "true" : "false").c_str(), cf); fclose(cf); }
    return done(E, r);
}
// SP2: a member asleep 10 min (it neither ticks nor hears), every member re-issuing every 2 min: every fresh card <= 10 s after it wakes
static Res c_sp2(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), T = def(o.trials, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none, -1, 120);
    struct Tr { int x = -1, missing = -1, n = 0; std::map<std::string, uint64_t> snap; };
    std::vector<Tr> tr((size_t) T);
    for (int k = 0; k < T; k++) {
        const double t0 = 300.0 + 900.0 * k;
        E.at(t0, [&E, &w, &tr, k, t0] { Tr & r = tr[(size_t) k];
            for (int tries = 0; tries < 50 && r.x < 0; tries++) { const int c = w.members[(size_t) E.rng.below(w.members.size())]; if (E.dev[(size_t) E.vn[(size_t) c].dev].online && E.vn[(size_t) c].p->swarm().active_n() >= 1) r.x = c; }
            if (r.x >= 0) E.dev[(size_t) E.vn[(size_t) r.x].dev].sleep_until = (int64_t) ((t0 + 600.0) * 1e6); });
        E.at(t0 + 600.0, [&E, &w, &tr, k] { Tr & r = tr[(size_t) k]; if (r.x < 0) return;   // the fresh cards at its wake
            for (int m : w.members) if (m != r.x && E.dev[(size_t) E.vn[(size_t) m].dev].online && E.vn[(size_t) m].p->own_seq()) r.snap[E.vn[(size_t) m].key] = E.vn[(size_t) m].p->own_seq(); });
        E.at(t0 + 610.0, [&E, &tr, k] { Tr & r = tr[(size_t) k]; if (r.x < 0) return; r.missing = 0; const auto & v = E.vn[(size_t) r.x].p->view();
            for (auto & sn : r.snap) { r.n++; auto c = v.find(sn.first); if (c == v.end() || c->second.seq < sn.second) r.missing++; } });
    }
    E.run_until(300.0 + 900.0 * T + 5);
    int n = 0, ok = 0, worst = 0; for (auto & r : tr) { if (r.missing < 0) continue; n++; ok += r.missing == 0; worst = std::max(worst, r.missing); }
    Res r; r.rule = "SP2: a member asleep 10 min: every card fresh at its wake is in its store <= 10 s after (the wake's SYNC)";
    r.pass = n > 0 && ok == n; r.measures = fmt("{\"trials\": %d, \"right\": %d, \"most_missing\": %d}", n, ok, worst); return done(E, r);
}
// SP4: one key holding two blocks (one device in swarms 0 and 1): both cards at every member of each swarm and at every head; no TWICE
static Res c_sp4(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 20); HostileSw none;   // v12 (round 328): 20 heads, so that a head of each block ranks the key (5 ranked it in 2 head nodes of 10)
    World w0 = make_swarm(E, 0, S, 0, H, none), w1 = make_swarm(E, 1, S, 0, 0, none);
    const int d = E.add_dev(OPEN); NodeConf c0; c0.block = 0; c0.reachable = true; const int a = E.add_node(d, c0); NodeConf c1 = c0; c1.block = 1; const int b = E.add_node(d, c1, false, E.vn[(size_t) a].key);
    for (int k = 0; k < 8; k++) { E.vn[(size_t) a].p->contact(E.vn[(size_t) w0.members[(size_t) E.rng.below(w0.members.size())]].key); E.vn[(size_t) b].p->contact(E.vn[(size_t) w1.members[(size_t) E.rng.below(w1.members.size())]].key); }
    E.at(5.0, [&E, a] { E.publish(a); }); E.at(5.5, [&E, b] { E.publish(b); });
    std::vector<int> h1;   // each head observes block 1 too (a second node on its device)
    for (int h : w0.heads) { NodeConf c; c.block = 1; c.member = false; const int i = E.add_node(E.vn[(size_t) h].dev, c, true); h1.push_back(i);
        for (int k = 0; k < 3; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) w1.members[(size_t) E.rng.below(w1.members.size())]].key);
        E.at(12.0, [&E, i] { E.vn[(size_t) i].p->want(E.ts(), 1, 3); E.drain(i); }); }
    int twice = 0; E.on_ev = [&](int, const DirEvent & e) { if (e.kind == EV_TWICE) twice++; };
    E.run_until(120); const std::string K = E.vn[(size_t) a].key;
    int m0 = 0, m1 = 0, n0 = 0, n1 = 0, hd = 0;
    for (int i : w0.members) { n0++; auto v = E.vn[(size_t) i].p->view().find(K); m0 += v != E.vn[(size_t) i].p->view().end() && v->second.block == 0; }
    for (int i : w1.members) { n1++; auto v = E.vn[(size_t) i].p->view().find(K); m1 += v != E.vn[(size_t) i].p->view().end() && v->second.block == 1; }
    // v12 (round 328): the heads by the oracle (03.8: a head holds its ranked set): a head node of a block holds the key's card
    // of that block wherever its oracle ranks it there, and never the other block's card
    std::vector<int> cand0 = w0.members, cand1 = w1.members; cand0.push_back(a); cand1.push_back(b); int need0 = 0, need1 = 0, wrong = 0;
    for (size_t j = 0; j < w0.heads.size(); j++) for (int blk = 0; blk < 2; blk++) { const int hn = blk ? h1[j] : w0.heads[j];
        const auto & v = E.vn[(size_t) hn].p->view(); auto it = v.find(K); if (it != v.end() && it->second.block != (uint16_t) blk) wrong++;
        if (!oracle(E, hn, blk ? cand1 : cand0, E.ts(), 5.0).count(blk ? b : a)) continue; (blk ? need1 : need0)++; hd += it != v.end() && it->second.block == (uint16_t) blk; }
    Res r; r.rule = "SP4: one key holding two blocks: its block-0 card at every member of swarm 0, its block-1 card at every member of swarm 1; at every head node whose oracle ranks it in a block (5c), that block's card (some head ranking it in each block), never the other block's; no TWICE anywhere";
    r.pass = m0 == n0 && m1 == n1 && need0 > 0 && need1 > 0 && hd == need0 + need1 && wrong == 0 && twice == 0;
    r.measures = fmt("{\"swarm0\": %d, \"swarm0_hold\": %d, \"swarm1\": %d, \"swarm1_hold\": %d, \"heads\": %zu, \"ranking_block0\": %d, \"ranking_block1\": %d, \"holding_where_ranked\": %d, \"other_block_card_at_a_head\": %d, \"twice_events\": %d}", n0, m0, n1, m1, w0.heads.size(), need0, need1, hd, wrong, twice);
    return done(E, r);
}
// KC1 (v44, round 727; directory-spec 3a.5b, open item B.45): 12 swarms of one model, 5 liar keys each in all 12, 10 heads
// observing all 12 (a node a block on one device): each liar key in at most K_MAX of a head device's views (DIR-I85); every
// honest member's card at every member of its swarm; key_cap said for liar keys only, and at least once
static Res c_kc1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 50), H = def(o.heads, 10), NB = 12, NL = 5; HostileSw none; std::vector<World> ws;
    for (int b = 0; b < NB; b++) ws.push_back(make_swarm(E, (uint16_t) b, S, 0, b == 0 ? H : 0, none));
    std::vector<std::vector<int>> hn(ws[0].heads.size());   // a head device's node of each block (block 0's from make_swarm)
    for (size_t j = 0; j < ws[0].heads.size(); j++) { hn[j].push_back(ws[0].heads[j]);
        for (int b = 1; b < NB; b++) { NodeConf c; c.block = (uint16_t) b; c.member = false; const int i = E.add_node(E.vn[(size_t) ws[0].heads[j]].dev, c, true); hn[j].push_back(i);
            for (int k = 0; k < 3; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) ws[(size_t) b].members[(size_t) E.rng.below(ws[(size_t) b].members.size())]].key);
            E.at(12.0 + 0.01 * b, [&E, i, b] { E.vn[(size_t) i].p->want(E.ts(), (uint16_t) b, 3); E.drain(i); }); } }
    std::set<std::string> liars;
    for (int l = 0; l < NL; l++) { const int d = E.add_dev(OPEN); std::string key;
        for (int b = 0; b < NB; b++) { NodeConf c; c.block = (uint16_t) b; c.reachable = true; const int i = E.add_node(d, c, false, key); if (key.empty()) { key = E.vn[(size_t) i].key; liars.insert(key); }
            for (int k = 0; k < 8; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) ws[(size_t) b].members[(size_t) E.rng.below(ws[(size_t) b].members.size())]].key);
            E.at(5.0 + 0.1 * b + 0.01 * l, [&E, i] { E.publish(i); }); } }
    int notes_liar = 0, notes_honest = 0; E.on_ev = [&](int, const DirEvent & e) { if (e.kind == EV_NOTE && e.text.compare(0, 7, "key_cap") == 0) (liars.count(e.key) ? notes_liar : notes_honest)++; };
    E.run_until(120);
    int most = 0, at8 = 0, pairs = 0, held = 0; uint64_t refused = 0;
    for (auto & hv : hn) for (auto & L : liars) { int n = 0; for (int i : hv) n += E.vn[(size_t) i].p->view().count(L) > 0; most = std::max(most, n); at8 += n == K_MAX; }
    for (auto & hv : hn) for (int i : hv) refused += E.vn[(size_t) i].p->key_cap();
    for (int b = 0; b < NB; b++) for (int i : ws[(size_t) b].members) for (int j : ws[(size_t) b].members) { if (i == j) continue; pairs++; auto v = E.vn[(size_t) i].p->view().find(E.vn[(size_t) j].key); held += v != E.vn[(size_t) i].p->view().end() && v->second.block == (uint16_t) b; }
    Res r; r.rule = "KC1 (directory-spec 3a.5b, DIR-I85): 12 swarms of one model, 5 liar keys each in all 12, 10 heads observing all 12: at 120 s each liar key held in at most 8 of a head device's 12 views; every honest member's card at every member of its swarm; key_cap said for liar keys only, at least once";
    r.pass = most <= K_MAX && held == pairs && notes_honest == 0 && notes_liar > 0;
    r.measures = fmt("{\"head_devices\": %zu, \"liars\": %zu, \"liar_blocks_most\": %d, \"head_liar_pairs_at_8\": %d, \"key_cap_refused_at_heads\": %llu, \"notes_liar\": %d, \"notes_honest\": %d, \"member_pairs\": %d, \"member_pairs_held\": %d}",
                     hn.size(), liars.size(), most, at8, (unsigned long long) refused, notes_liar, notes_honest, pairs, held);
    return done(E, r);
}
// SP5: a member whose published card is a hand-over card (field 11 loopback): 30 s later held by nobody else
static Res c_sp5(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, H, none);
    const int d = E.add_dev(OPEN); NodeConf c; c.block = 0; c.h.local_card = true; const int x = E.add_node(d, c);
    for (int k = 0; k < 8; k++) E.vn[(size_t) x].p->contact(E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].key);
    for (int k = 0; k < 2; k++) E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].p->contact(E.vn[(size_t) x].key);
    E.at(60.0, [&E, x] { E.publish(x); }); E.run_until(90.0);
    int held = 0; for (size_t i = 0; i < E.vn.size(); i++) if ((int) i != x && E.vn[i].p->view().count(E.vn[(size_t) x].key)) held++;
    Res r; r.rule = "SP5: a hand-over card (field 11 loopback) published by a member: held by no other node 30 s later (CARD-I2, M5)";
    r.pass = held == 0; r.measures = fmt("{\"held_elsewhere\": %d}", held); return done(E, r);
}
// SP6: plan 06's evidence: a head's EXEV of 40,000 bytes (40 pieces) and a member's EXVF, 5% loss: at every honest online member and every
// head <= 10 s; a forged EXVF sent by a member to its neighbours held by nobody
static std::string emu_item(Emu & E, int i, uint8_t kind, size_t size, bool forged) {
    const std::string K = E.vn[(size_t) i].key; std::string k32 = K; k32.resize(32, '\0');
    const uint64_t tms = (uint64_t) ((NodeConf().unix0 + E.ts()) * 1000.0); std::string r;
    if (kind == spread::K_EXEV) { r = "DNEX1" + k32 + std::string(32, 'x'); put_u(r, tms, 8); if (r.size() + 64 < size) r += std::string(size - 64 - r.size(), 'e'); }
    else { r = "DNXV1" + std::string(32, 'h') + k32; put_u(r, 3, 2); r += "cpu"; r.push_back('\0'); put_u(r, tms, 8); }
    return r + E.vn[(size_t) i].p->sign((forged ? "forged|" : "") + std::string(spread::item_domain(kind)) + r);
}
static Res c_sp6(const Opt & o) {
    Opt oo = o; if (oo.loss <= 0) oo.loss = 0.05;
    Emu E(oo, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, H, none);
    std::string idx, idv, idf; int offered = 0;
    E.at(120.0, [&E, &w, &idx, &idv, &idf, &offered] {
        const int h = w.heads[0], m = w.members[0], f = w.members[1];
        const std::string ex = emu_item(E, h, spread::K_EXEV, 40000, false), vf = emu_item(E, m, spread::K_EXVF, 0, false), fg = emu_item(E, f, spread::K_EXVF, 0, true);
        offered += E.vn[(size_t) h].p->offer_item(E.ts(), spread::K_EXEV, ex); offered += E.vn[(size_t) m].p->offer_item(E.ts(), spread::K_EXVF, vf); E.drain(h); E.drain(m);
        idx = E.vn[(size_t) h].p->spreader().id_of(E.vn[(size_t) h].key, get_u(ex, 69, 8)); idv = E.vn[(size_t) m].p->spreader().id_of(E.vn[(size_t) m].key, get_u(vf, 71 + 3 + 1, 8));   // (v12: t at 71 + the kind + the outcome: integrity-spec 6b, 5b.3)
        idf = E.vn[(size_t) f].p->spreader().id_of(E.vn[(size_t) f].key, get_u(fg, 71 + 3 + 1, 8));
        std::string g = idf; g.push_back('\0'); g.push_back((char) spread::K_EXVF); put_u(g, fg.size(), 2); g += fg;   // the forged one, sent as a GOSSIP to its neighbours
        for (auto & k : E.vn[(size_t) f].p->swarm().active()) E.send(f, DirOut{ k, std::string(1, (char) spread::F_GOSSIP) + E.vn[(size_t) f].p->swarm_sid() + g, false }); });
    int all = 0, n = 0, forged = 0, nh = 0, heads_ok = 0;
    E.at(130.0, [&] { for (int i : w.members) { if (!E.dev[(size_t) E.vn[(size_t) i].dev].online) continue; n++; const auto & sp = E.vn[(size_t) i].p->spreader(); all += sp.has_item(idx) && sp.has_item(idv); }
        for (int h : w.heads) { nh++; const auto & sp = E.vn[(size_t) h].p->spreader(); heads_ok += sp.has_item(idx) && sp.has_item(idv); }
        for (size_t i = 0; i < E.vn.size(); i++) forged += E.vn[i].p->spreader().has_item(idf); });
    E.run_until(131.0);
    Res r; r.rule = "SP6: a head's EXEV of 40,000 bytes and a member's EXVF, 5% loss: at every honest online member and every head <= 10 s; a forged EXVF held by nobody (DIR-I36)";
    r.pass = offered == 2 && n > 0 && all == n && heads_ok == nh && forged == 0;
    r.measures = fmt("{\"offered\": %d, \"members\": %d, \"members_hold_both\": %d, \"heads\": %d, \"heads_hold_both\": %d, \"forged_held\": %d}", offered, n, all, nh, heads_ok, forged);
    return done(E, r);
}

// ---------------------------------------------------------------- 03.8's cases (directory-spec 5c): a head's view
static int honest_in(Emu & E, const std::vector<std::string> & keys, size_t first) { int n = 0; for (size_t j = 0; j < keys.size() && j < first; j++) if (!E.hostile_keys.count(keys[j])) n++; return n; }
// HV1 (20% hide: every head's best 16 hold >= 8 honest members in 99% of head-minutes) and HV2 (every head's view holds >= 2 networks)
static Res c_hv12(const Opt & o, bool hv1) {
    Emu E(o, o.seed); HostileSw hs = hv1 ? parse_hostile(o.hostile.empty() ? "hide:0.2" : o.hostile) : parse_hostile(o.hostile);
    const int S = def(o.nodes, 600), H = def(o.heads, 50); const double mins = o.minutes > 0 ? o.minutes : (hv1 ? 60 : 12);
    World w = make_swarm(E, 0, S, 0, H, hs, -1, 1800, hv1 ? 8 : 3);   // v14 (decision 154 (3)): HV1's heads 8 contacts, as a real head's search gives 8 entries
    int checks = 0, right = 0, worst = 99;
    for (double t = hv1 ? 300 : 120; t <= mins * 60; t += 60) E.at(t, [&E, &w, &checks, &right, &worst, hv1] {
        for (int h : w.heads) { checks++; const auto v = E.vn[(size_t) h].p->head_view();
            if (hv1) { const int n = honest_in(E, v, 16); worst = std::min(worst, n); right += n >= 8; }
            else { std::set<std::string> nets; for (auto & k : v) { auto it = E.by_key.find(k); if (it != E.by_key.end()) nets.insert(std::to_string(E.dev[(size_t) E.vn[(size_t) it->second].dev].asn)); } worst = std::min(worst, (int) nets.size()); right += nets.size() >= 2; } } });
    E.run_until(mins * 60 + 1);
    Res r; r.rule = hv1 ? "HV1: 20% hide, 600 members, 50 heads (decision 154: 8 contacts each): every head's best 16 hold >= 8 honest members in >= 99% of head-minutes (from 300 s)" : "HV2: members over 20 networks: every head's view holds >= 2 networks, every minute from 120 s";
    r.pass = checks > 0 && (hv1 ? right * 100 >= 99 * checks : right == checks);
    r.measures = fmt("{\"checks\": %d, \"right\": %d, \"%s\": %d}", checks, right, hv1 ? "fewest_honest_of_16" : "fewest_networks", worst); return done(E, r);
}
// HV3: a claimer (10 times the speed in its card) and its honest twin on one device: their places in every head's measured order differ by at most 1
static Res c_hv3(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 60), H = def(o.heads, 20); HostileSw none; World w = make_swarm(E, 0, S, 0, H, none);
    const int d = E.add_dev(OPEN); NodeConf c; c.block = 0; c.reachable = true; c.claim = 10; const int a = E.add_node(d, c); NodeConf c2 = c; c2.claim = 1; const int b = E.add_node(d, c2);
    for (int x : { a, b }) { for (int k = 0; k < 8; k++) E.vn[(size_t) x].p->contact(E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].key); E.at(5.0, [&E, x] { E.publish(x); }); }
    int both = 0, ok = 0, unordered = 0; double worst = 0;
    E.at(400.0, [&] { for (int h : w.heads) { auto & ob = E.vn[(size_t) h].p->observer(); const double ra = ob.rtt(E.vn[(size_t) a].key), rb = ob.rtt(E.vn[(size_t) b].key); if (ra < 0 || rb < 0) continue;
        both++; const auto v = ob.view(1000); bool sorted = true;   // DIR-I19: its order is its own measured trips (unmeasured last), nothing a card claims
        for (size_t j = 0; j + 1 < v.size(); j++) { const double x = ob.rtt(v[j]), y = ob.rtt(v[j + 1]); if ((x < 0 && y >= 0) || (x >= 0 && y >= 0 && x > y + 1e-12)) sorted = false; }
        const double rel = std::fabs(ra - rb) / std::max(1e-6, rb); worst = std::max(worst, rel); unordered += !sorted; ok += sorted && rel <= 0.25; } });
    E.run_until(401.0);
    Res r; r.rule = "HV3: a card claiming 10 times its speed and its honest twin on one device: every head that measured both orders its view by its own measured trips only, and measures the two within 25% of each other (DIR-I19)";
    r.pass = both > 0 && ok == both; r.measures = fmt("{\"heads_with_both\": %d, \"right\": %d, \"not_by_measure\": %d, \"largest_difference\": %.3f}", both, ok, unordered, worst); return done(E, r);
}
// HV4: every head's entries are three fake-swarm nodes (their own swarm of 10) and one honest member: >= 1 honest source within 2 draws; the disagreement said.
// v16 (round 335, decision 161; directory-spec 5c.7): the draws a head began while its asks to its honest entry waited on that
// session's opening count as one (they reach the entry together: decision 150's principle, a relayed opening is the link's);
// the old count is kept in the line (`honest_source_within_2_draws`)
static Res c_hv4(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 20); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    std::vector<int> fake; for (int k = 0; k < 10; k++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 1000 + k % 3; NodeConf c; c.block = 0; c.h.fake_swarm = true; c.reachable = true; fake.push_back(E.add_node(d, c)); }
    for (int f : fake) { for (int g : fake) if (g != f) E.vn[(size_t) f].p->contact(E.vn[(size_t) g].key); E.at(E.rng.range(0, 10), [&E, f] { E.publish(f); }); }
    std::vector<int> heads; int notes = 0; E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_NOTE && E.vn[(size_t) i].head) notes++; };
    std::map<int, int> honest_of; std::map<int, std::vector<double>> asked_at; std::map<int, double> up_at;   // v16: a head's honest entry; its SAMPLEs to it; that session up
    for (int h = 0; h < H; h++) { const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true); heads.push_back(i);
        for (int k = 0; k < 3; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) fake[(size_t) E.rng.below(fake.size())]].key);
        const int he = w.members[(size_t) E.rng.below(w.members.size())]; E.vn[(size_t) i].p->contact(E.vn[(size_t) he].key); honest_of[i] = he;
        E.at(60.0 + 0.1 * h, [&E, i] { E.vn[(size_t) i].p->want(E.ts(), 0, 3); E.drain(i); }); }
    E.on_out = [&E, &honest_of, &asked_at](int i, const DirOut & m) { auto h = honest_of.find(i); if (h == honest_of.end() || m.raw || m.bytes.empty() || (uint8_t) m.bytes[0] != view::F_SAMPLE || m.to_key != E.vn[(size_t) h->second].key) return; asked_at[i].push_back(E.ts()); };
    E.on_open = [&E, &honest_of, &up_at](int da, int db, int64_t ready) { for (auto & h : honest_of) { if (up_at.count(h.first)) continue; const int a = E.vn[(size_t) h.first].dev, b = E.vn[(size_t) h.second].dev;
        if ((da == a && db == b) || (da == b && db == a)) up_at[h.first] = ready / 1e6; } };   // (the first session between a head's device and its honest entry's)
    std::map<int, int> draws_at; int ok = 0, ok_old = 0, waited = 0, most_waiting = 0;
    for (double t = 61; t <= 180; t += 1) E.at(t, [&E, &heads, &draws_at] { for (int i : heads) { if (draws_at.count(i)) continue; for (auto & k : E.vn[(size_t) i].p->sources()) if (!k.empty() && !E.hostile_keys.count(k)) { draws_at[i] = (int) E.vn[(size_t) i].p->observer().n_draws; break; } } });
    E.run_until(181.0);
    for (int i : heads) { auto it = draws_at.find(i); if (it == draws_at.end()) continue; ok_old += it->second <= 2;
        int w8 = 0; auto u = up_at.find(i); if (u != up_at.end()) for (double s : asked_at[i]) w8 += s < u->second;   // its asks sent before that session was up (one a draw: every draw asks every entry)
        if (w8 > 1) waited++; most_waiting = std::max(most_waiting, w8); ok += it->second - std::max(0, w8 - 1) <= 2; }
    Res r; r.rule = "HV4: entries three fake-swarm nodes and one honest member: every head holds >= 1 honest source within 2 draws, the draws begun while its asks to its honest entry waited on that session's opening counted as one (decision 161); the entries' disagreement said in the log";
    r.pass = ok == H && notes > 0; r.measures = fmt("{\"heads\": %d, \"honest_source_within_2_draws_opening_as_one\": %d, \"honest_source_within_2_draws\": %d, \"heads_with_draws_on_one_opening\": %d, \"most_draws_on_one_opening\": %d, \"notes\": %d}", H, ok, ok_old, waited, most_waiting, notes); return done(E, r);
}
// HV5: 60 min: every slot but the cache's re-drawn at least once; the cache's source (a known member) kept throughout while it answers
// HV6 (v9.5o, directory-spec 5c.2, DIR-I41): 600 members on 30 networks, 30% of them filling and emptying (no room for a
// minute, room for a minute, each re-issued), 20 heads, no hostile node, 30 minutes: no head counts a hiding source.
// (The test of the test: v9.5n's count could pass this too, since a false strike needs three checks in a row; the
// selftest HD is what tells the two apart; HV6 guards DIR-I41 under churn of room.)
static Res c_hv6(const Opt & o) {
    Opt oo = o; if (oo.asn <= 0 || oo.asn > 30) oo.asn = 30;
    Emu E(oo, o.seed); const int S = def(o.nodes, 600), H = def(o.heads, 20); const double mins = o.minutes > 0 ? o.minutes : 30;
    std::vector<int> mem, flip;
    for (int j = 0; j < S; j++) { const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.reachable = E.dev[(size_t) d].cls == OPEN; const int i = E.add_node(d, c); mem.push_back(i); if (E.rng.u() < 0.3) flip.push_back(i); }
    for (int i : mem) for (int k = 0; k < 8; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) mem[(size_t) E.rng.below(mem.size())]].key);
    for (int i : mem) { const double t = E.rng.range(0.0, 10.0); E.at(t, [&E, i] { E.publish(i); }); }
    for (int i : flip) { const double t0 = 60.0 + E.rng.range(0.0, 60.0); for (double t = t0; t < mins * 60; t += 60) { const bool fullnow = ((int) ((t - t0) / 60.0)) % 2 == 0;
        E.at(t, [&E, i, fullnow] { E.vn[(size_t) i].p->set_room(fullnow ? 0 : 2); E.publish(i); }); } }
    std::vector<int> heads;
    for (int h = 0; h < H; h++) { const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true);
        for (int k = 0; k < 3; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) mem[(size_t) E.rng.below(mem.size())]].key);
        E.at(12.0 + 0.01 * h, [&E, i] { E.vn[(size_t) i].p->want(E.ts(), 0, 3); E.drain(i); }); heads.push_back(i); }
    E.run_until(mins * 60);
    uint64_t hid = 0, turns = 0; for (int h : heads) { hid += E.vn[(size_t) h].p->observer().n_hiding; turns += E.vn[(size_t) h].p->observer().n_turns; }
    Res r; r.rule = "HV6: 600 members on 30 networks, 30% filling and emptying every minute, 20 heads, honest sources only, 30 minutes: no head counts a hiding source (DIR-I41)";
    r.pass = hid == 0; r.measures = fmt("{\"members\": %d, \"filling\": %zu, \"heads\": %d, \"hiding_counted\": %llu, \"turns\": %llu}", S, flip.size(), H, (unsigned long long) hid, (unsigned long long) turns);
    return done(E, r);
}
static Res c_hv5(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 20); const double mins = o.minutes > 0 ? o.minutes : 60; HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    std::vector<std::pair<int, std::string>> heads;
    for (int h = 0; h < H; h++) { const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true);
        const int m = w.members[(size_t) E.rng.below(w.members.size())]; E.vn[(size_t) i].p->know(E.vn[(size_t) m].key); E.pre_session(d, E.vn[(size_t) m].dev); heads.push_back({ i, E.vn[(size_t) m].key });
        E.at(60.0 + 0.1 * h, [&E, i] { E.vn[(size_t) i].p->want(E.ts(), 0, 3); E.drain(i); }); }
    std::map<int, int> lost; for (double t = 120; t <= mins * 60; t += 30) E.at(t, [&E, &heads, &lost] { for (auto & hk : heads) { const auto s = E.vn[(size_t) hk.first].p->sources(); if (s.empty() || s[0] != hk.second) lost[hk.first]++; } });
    E.run_until(mins * 60 + 1);
    int kept = 0, redrawn = 0; for (auto & hk : heads) { auto & ob = E.vn[(size_t) hk.first].p->observer(); kept += !lost.count(hk.first) && ob.kept(0); redrawn += ob.redrawn(1) >= 1 && ob.redrawn(2) >= 1; }
    Res r; r.rule = "HV5: 60 min: the cache's source (a known member) kept as source 1 throughout; the other two slots re-drawn at least once each";
    r.pass = kept == H && redrawn == H; r.measures = fmt("{\"heads\": %d, \"cache_source_kept\": %d, \"others_redrawn\": %d}", H, kept, redrawn); return done(E, r);
}

// ---------------------------------------------------------------- 03.3's case (directory-spec 3a.4): the TWICE
// TW1: a `twice` member (its two cards of one sequence, in turn, to whoever GRAFTs them) in a swarm of 200 with 5 heads:
// 150 s after its card's issue its TWICE is held by every honest online member, that card (its sequence) is in no honest
// store (a member's or a head's), and no TWICE of an honest key is seen anywhere. A head keeps the TWICE only when it knows
// the key (m6: its ranked set holds the card): how many heads hold it is reported, not ruled
// v22 (decision 202 (2), directory-spec 3a.8): a member keeps the TWICE only for a key it knows too (m6: a card of it taken,
// held or kept apart): the TWICE is demanded at every honest online member that took a card of the key (its EV_CARD_NEW or
// EV_CARD_UPD, or a TWICE of it seen); the others are reported (`never_knew`) and must hold no card of it (the store check)
// v30 (round 526, directory-spec 5c.12, DIR-I77): OB1, heads beyond the capacity: one swarm of S members (6 observers each), H heads of
// three sources: H x 3 subscriptions for S x 6 places; at the end every head holds a source, the members' mean sent within DIR-I2;
// the refusals and the empty draws counted (the comparison with --pace 0 is the round's, not this case's rule)
static Res c_ob1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 60), H = def(o.heads, 150); const double mins = o.minutes > 0 ? o.minutes : 20;
    World w = make_swarm(E, 0, S, 0, H, HostileSw());
    E.run_until(mins * 60 + 1); E.finish();
    uint64_t rs = 0, rg = 0, pc = 0, tops = 0, tobs = 0, beats = 0; int hs[4] = { 0, 0, 0, 0 }, ha[4] = { 0, 0, 0, 0 };
    for (int i : w.members) { auto & sv = E.vn[(size_t) i].p->server(); rs += sv.n_refused; tops += sv.n_tops; tobs += sv.n_tops_obs; beats += sv.n_beats; }
    for (int i : w.heads) { auto & ob = E.vn[(size_t) i].p->observer(); rg += ob.n_refused; pc += ob.n_paced; int n = 0; for (auto & k : ob.sources()) if (!k.empty()) n++; hs[std::min(3, n)]++; ha[std::min(3, ob.n_answered())]++; }   // (v32: ha, a source counted once it answered)
    double tb = 0, ons = 0; for (int i : w.members) { const Dev & d = E.dev[(size_t) E.vn[(size_t) i].dev]; auto f = d.fb.find(0x31); if (f != d.fb.end()) tb += f->second; ons += d.online_us / 1e6; }
    double ms = 0, mx = 0; for (int i : w.members) { const Dev & d = E.dev[(size_t) E.vn[(size_t) i].dev]; const double r = d.sent / std::max(1.0, d.online_us / 1e6); ms += r; mx = std::max(mx, r); } ms /= std::max(1, S);
    double hr = 0; for (int i : w.heads) { const Dev & d = E.dev[(size_t) E.vn[(size_t) i].dev]; hr += d.sent / std::max(1.0, d.online_us / 1e6); } hr /= std::max(1, H);
    const int fit = S * 6 / 3, held = H - ha[0];   // v32 (5c.12's tests, round 535): the heads the places can serve one source each
    Res r; r.rule = "OB1 (5c.12, DIR-I77; v32): one swarm of S members (6 places each) and H heads of three sources, 20 minutes: a head holds a source only once it answered a TOP; where H x 3 <= S x 6 every head holds one at the end, else at least S x 6 / 3 heads do; the members' mean against DIR-I2 reported";
    r.pass = (H * 3 <= S * 6 ? ha[0] == 0 : held >= std::min(H, fit)) && !E.guard;
    r.measures = fmt("{\"members\": %d, \"heads\": %d, \"pace\": %s, \"refused_sent\": %llu, \"refused_got\": %llu, \"paced\": %llu, \"heads_by_sources\": [%d, %d, %d, %d], \"heads_by_answered\": [%d, %d, %d, %d], \"heads_holding\": %d, \"places_fit\": %d, \"members_mean_sent_Bps\": %.0f, \"members_busiest_sent_Bps\": %.0f, \"heads_mean_sent_Bps\": %.0f, \"tops_sent\": %llu, \"tops_at_observe\": %llu, \"beats_sent\": %llu, \"members_top_Bps\": %.0f}",
                     S, H, o.vw.pace ? "true" : "false", (unsigned long long) rs, (unsigned long long) rg, (unsigned long long) pc, hs[0], hs[1], hs[2], hs[3], ha[0], ha[1], ha[2], ha[3], held, fit, ms, mx, hr,
                     (unsigned long long) tops, (unsigned long long) tobs, (unsigned long long) beats, tb / std::max(1.0, ons));
    return done(E, r);
}
static Res c_tw1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, H, none);
    const int d = E.add_dev(OPEN); NodeConf c; c.block = 0; c.h.twice = true; c.reachable = true; const int x = E.add_node(d, c); const std::string K = E.vn[(size_t) x].key;
    for (int k = 0; k < 8; k++) E.vn[(size_t) x].p->contact(E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].key);
    for (int k = 0; k < 4; k++) E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].p->contact(K);
    E.at(60.0, [&E, x] { E.publish(x); });
    int honest_twice = 0; std::set<int> knew; E.on_ev = [&](int i, const DirEvent & e) { if (e.kind == EV_TWICE && e.key != K) honest_twice++;
        if (e.key == K && (e.kind == EV_CARD_NEW || e.kind == EV_CARD_UPD || e.kind == EV_TWICE)) knew.insert(i); };   // (v22: the nodes that knew the key, m6)
    int n = 0, held = 0, card_held = 0, nh = 0, heads_held = 0, nk = 0, k_held = 0; uint64_t probes = 0;
    E.at(210.0, [&] { const std::string id = E.vn[(size_t) x].p->spreader().id_of(K, spread::TWICE_T); const uint64_t s = E.vn[(size_t) x].p->own_seq();
        for (int i : w.members) { if (!E.dev[(size_t) E.vn[(size_t) i].dev].online) continue; n++; auto & sp = E.vn[(size_t) i].p->spreader(); held += sp.has_item(id); probes += sp.n_vprobe;
            if (knew.count(i)) { nk++; k_held += sp.has_item(id); }
            auto v = E.vn[(size_t) i].p->view().find(K); if (v != E.vn[(size_t) i].p->view().end() && v->second.seq == s) card_held++; }
        for (int h : w.heads) { nh++; heads_held += E.vn[(size_t) h].p->spreader().has_item(id);
            auto v = E.vn[(size_t) h].p->view().find(K); if (v != E.vn[(size_t) h].p->view().end() && v->second.seq == s) card_held++; } });
    E.run_until(211.0);
    Res r; r.rule = "TW1: a twice member (two cards of one sequence) in a swarm of 200 with 5 heads: 150 s after its issue its TWICE at every honest online member that took a card of the key (decision 202 (2): m6, a member keeps it only for a key it knows), that card in no honest store (members and heads), no TWICE of an honest key (DIR-I11, 3a.4)";
    r.pass = n > 0 && nk > 0 && k_held == nk && card_held == 0 && honest_twice == 0;
    r.measures = fmt("{\"members\": %d, \"hold_twice\": %d, \"knew\": %d, \"knew_hold_twice\": %d, \"never_knew\": %d, \"hold_its_card\": %d, \"heads\": %d, \"heads_hold_twice\": %d, \"honest_twice_events\": %d, \"version_probes\": %llu}", n, held, nk, k_held, n - nk, card_held, nh, heads_held, honest_twice, (unsigned long long) probes);
    { uint64_t late = 0; for (auto & v : E.vn) if (!v.hostile && v.p) late += v.p->spreader().n_twice_late;   // v29 (round 523, 3a.4): the TWICEs pulled once their key was known
      if (!r.measures.empty() && r.measures.back() == '}') { r.measures.pop_back(); r.measures += fmt(", \"twice_late\": %llu}", (unsigned long long) late); } }
    return done(E, r);
}

// ---------------------------------------------------------------- 03.9's cases (directory-spec 12): a model's availability
// A head of a model of B blocks (one head node a block, all on one device), each block its own swarm; the aggregator is
// mt-node's (avail::Model over each node's avail_block), ticked every 0.5 s; the line is up when a node heard a frame in 15 s.
// one region, one-way trips 5-30 ms: every reached holder is nearby (12.1: 80 ms a round trip), so the cases test the counts and
// the hysteresis, not SLOW (named: SLOW is checked by the selftest only)
static Opt av_opt(const Opt & o) { Opt x = o; x.regions = 1; x.d_hi = std::min(x.d_hi, 30.0); x.d_lo = std::min(x.d_lo, x.d_hi); return x; }
struct AvHead { int dev = -1; std::vector<int> nodes; avail::Model m; avail::Conf ac; std::vector<std::pair<double, int>> log; };
static void av_tick(Emu & E, AvHead & h) {
    std::vector<avail::Block> bs; double heard = -1e18;
    for (int i : h.nodes) { bs.push_back(E.vn[(size_t) i].p->avail_block(E.ts(), h.ac)); heard = std::max(heard, E.vn[(size_t) i].p->heard()); E.drain(i); }
    if (h.m.tick(E.ts(), bs, E.ts() - heard < 15.0)) h.log.push_back({ E.ts(), h.m.state });
}
static void av_every(Emu & E, AvHead & h, double from, double to) { for (double t = from; t <= to; t += 0.5) E.at(t, [&E, &h] { av_tick(E, h); }); }
static AvHead av_head(Emu & E, const std::vector<World> & ws, double want_at) {   // the head: one device, a node a block, 3 contacts each from its swarm
    AvHead h; h.dev = E.add_dev(OPEN); h.m.setup(h.ac);   // (an open head: no relay's detour in its measures)
    for (size_t b = 0; b < ws.size(); b++) { NodeConf c; c.block = (uint16_t) b; c.member = false; const int i = E.add_node(h.dev, c, true); h.nodes.push_back(i);
        for (int k = 0; k < 3; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) ws[b].members[(size_t) E.rng.below(ws[b].members.size())]].key);
        E.at(want_at + 0.01 * (double) b, [&E, i, b] { E.vn[(size_t) i].p->want(E.ts(), (uint16_t) b, 3); E.drain(i); }); }
    return h;
}
static void av_dht(Emu & E, const Opt & o) { E.dht_on = true; E.dht.paths = o.dht_paths; E.dht.density = !o.no_density; E.dht.build(def(o.dht_nodes, 2000), o.seed, std::string(), 0, std::vector<uint64_t>()); }
static std::string av_log(const AvHead & h) { std::string s = "["; for (size_t i = 0; i < h.m.changes.size(); i++) { const auto & c = h.m.changes[i]; s += fmt("%s{\"t\": %.1f, \"to\": \"%s\", \"held\": %.1f}", i ? ", " : "", c.t, avail::name(c.to), c.held); } return s + "]"; }
// AV1: a model of 4 blocks; block 3 held by 3 members of 3 networks who leave one by one (goodbyes): AVAILABLE -> AT RISK ->
// NOT AVAILABLE, the worse changes 10-11 s after their candidate began, NOT AVAILABLE only after the fresh search found none;
// two of them return: AVAILABLE again 60-61 s after its candidate began; never UNKNOWN after the first state
static Res c_av1(const Opt & o) {
    const Opt oo = av_opt(o); Emu E(oo, o.seed); av_dht(E, o); HostileSw none; std::vector<World> ws;
    for (int b = 0; b < 3; b++) ws.push_back(make_swarm(E, (uint16_t) b, def(o.nodes, 30), 0, 0, none));
    World w3; for (int j = 0; j < 3; j++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 101 + j; NodeConf c; c.block = 3; c.reachable = true; w3.members.push_back(E.add_node(d, c)); }
    for (int i : w3.members) { for (int j : w3.members) if (j != i) E.vn[(size_t) i].p->contact(E.vn[(size_t) j].key); E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); }
    ws.push_back(w3); AvHead h = av_head(E, ws, 12.0); av_every(E, h, 13.0, 800.0);
    double t_left2 = -1, t_left3 = -1, t_back = -1;
    E.at(300, [&E, &w3] { E.go_off(E.vn[(size_t) w3.members[0]].dev, true); });
    E.at(400, [&E, &w3, &t_left2] { E.go_off(E.vn[(size_t) w3.members[1]].dev, true); t_left2 = E.ts(); });
    E.at(500, [&E, &w3, &t_left3] { E.go_off(E.vn[(size_t) w3.members[2]].dev, true); t_left3 = E.ts(); });
    E.at(620, [&E, &w3] { E.go_on(E.vn[(size_t) w3.members[1]].dev); });
    E.at(622, [&E, &w3, &t_back] { E.go_on(E.vn[(size_t) w3.members[2]].dev); t_back = E.ts(); });
    E.run_until(801.0);
    std::vector<int> seq; for (auto & c : h.m.changes) seq.push_back(c.to);
    bool order = false, holds = true, unknown_late = false; size_t ia = 0;
    for (size_t i = 0; i < h.m.changes.size(); i++) { const auto & c = h.m.changes[i];
        if (c.to == avail::AVAILABLE && c.t < 300 && ia == 0) ia = i + 1;
        if (i > 0 && c.to == avail::UNKNOWN) unknown_late = true;
        const double want = c.to == avail::AVAILABLE && i > 0 ? 60.0 : 10.0; if (i > 0 && (c.held < want || c.held > want + 1.0)) holds = false; }
    { const int want[] = { avail::AVAILABLE, avail::AT_RISK, avail::NOT_AVAILABLE, avail::AVAILABLE }; size_t k = 0;
      for (size_t i = ia ? ia - 1 : seq.size(); i < seq.size() && k < 4; i++) if (seq[i] == want[k]) k++; else break; order = k == 4; }
    double t_na = -1; for (auto & c : h.m.changes) if (c.to == avail::NOT_AVAILABLE) t_na = c.t;
    Res r; r.rule = "AV1: block 3's three holders leave one by one: AVAILABLE -> AT RISK -> NOT AVAILABLE, each worse change 10-11 s after its candidate began (NOT AVAILABLE only after the fresh search found none, DIR-I23); two return: AVAILABLE 60-61 s after its candidate began; no UNKNOWN after the first state";
    r.pass = order && holds && !unknown_late && t_na > t_left3;
    r.measures = fmt("{\"changes\": %s, \"second_left\": %.1f, \"third_left\": %.1f, \"back\": %.1f}", av_log(h).c_str(), t_left2, t_left3, t_back); return done(E, r);
}
// AV2: a model of 2 blocks; block 1 held by 2 members, one of them offline 30 s and online 30 s (a crash each time): the
// state changes at most once in 10 s (DIR-I22) and never back to AVAILABLE while it flaps (a better state holds 60 s)
static Res c_av2(const Opt & o) {
    const Opt oo = av_opt(o); Emu E(oo, o.seed); HostileSw none; std::vector<World> ws; ws.push_back(make_swarm(E, 0, def(o.nodes, 30), 0, 0, none));
    World w1; for (int j = 0; j < 2; j++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 201 + j; NodeConf c; c.block = 1; c.reachable = true; w1.members.push_back(E.add_node(d, c)); }
    for (int i : w1.members) { for (int j : w1.members) if (j != i) E.vn[(size_t) i].p->contact(E.vn[(size_t) j].key); E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); }
    ws.push_back(w1); AvHead h = av_head(E, ws, 12.0); av_every(E, h, 13.0, 900.0);
    const int fd = E.vn[(size_t) w1.members[0]].dev; for (double t = 300; t < 900; t += 60) { E.at(t, [&E, fd] { E.go_off(fd, false); }); E.at(t + 30, [&E, fd] { E.go_on(fd); }); }
    E.run_until(901.0);
    bool spaced = true, back = false; for (size_t i = 1; i < h.m.changes.size(); i++) if (h.m.changes[i].t - h.m.changes[i - 1].t < 10.0) spaced = false;
    for (auto & c : h.m.changes) if (c.t > 340 && c.to == avail::AVAILABLE) back = true;
    Res r; r.rule = "AV2: one of a block's two holders flaps every 30 s: the state changes at most once in 10 s (DIR-I22) and never back to AVAILABLE while it flaps";
    r.pass = spaced && !back && !h.m.changes.empty(); r.measures = fmt("{\"changes\": %s}", av_log(h).c_str()); return done(E, r);
}
// AV3 (three sources claim 0 while the head reaches 3 holders: AVAILABLE throughout) and AV3b (one source claims 65,535 for a
// block whose one real holder with room the head reaches: AT RISK throughout): a one-block model, the sources set by the test switch
static Res c_av3(const Opt & o, bool b) {
    const Opt oo = av_opt(o); Emu E(oo, o.seed); World w; std::vector<int> liars;
    const int honest = b ? 1 : 3, others = b ? 2 : 3;
    for (int j = 0; j < honest + others; j++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 301 + j; NodeConf c; c.block = 0; c.reachable = true;
        if (j >= honest) { c.h.counts_lie = b ? (j == honest ? 65535 : -1) : 0; if (b) c.room = 0; }   // AV3: three liars (claims 0, room 2); AV3b: two members with no room, one claiming 65,535
        const int i = E.add_node(d, c); w.members.push_back(i); if (j >= honest) liars.push_back(i); }
    for (int i : w.members) { for (int j : w.members) if (j != i) E.vn[(size_t) i].p->contact(E.vn[(size_t) j].key); E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); }
    std::vector<World> ws = { w }; AvHead h = av_head(E, ws, 12.0);
    std::vector<std::string> src; if (b) { src.push_back(E.vn[(size_t) w.members[0]].key); for (int i : liars) src.push_back(E.vn[(size_t) i].key); } else for (int i : liars) src.push_back(E.vn[(size_t) i].key);
    E.at(14.0, [&E, &h, src] { E.vn[(size_t) h.nodes[0]].p->set_sources(E.ts(), src); E.drain(h.nodes[0]); });
    av_every(E, h, 13.0, 400.0); E.run_until(401.0);
    const int want = b ? avail::AT_RISK : avail::AVAILABLE; bool ok = !h.m.changes.empty() && h.m.changes[0].to == want; for (auto & c : h.m.changes) if (c.to != want) ok = false;
    std::vector<int> cm, cr; E.vn[(size_t) h.nodes[0]].p->observer().claims(cm, cr);
    Res r; r.rule = b ? "AV3b: one source claims 65,535 for a block whose one real holder (with room) the head reaches: AT RISK from its first state on, never AVAILABLE (the median; DIR-I34)"
                      : "AV3: the head's three sources claim 0 while it reaches 3 holders of 3 networks: AVAILABLE from its first state on (claims decide nothing; DIR-I34)";
    r.pass = ok; r.measures = fmt("{\"changes\": %s, \"claimed_members_median\": %d, \"claimed_room_median\": %d}", av_log(h).c_str(), avail::median3(cm), avail::median3(cr)); return done(E, r);
}
// AV4: the head's line cut 30 s (a partition of its device alone): UNKNOWN, never NOT AVAILABLE; AVAILABLE again after
static Res c_av4(const Opt & o) {
    const Opt oo = av_opt(o); Emu E(oo, o.seed); HostileSw none; std::vector<World> ws; ws.push_back(make_swarm(E, 0, def(o.nodes, 30), 0, 0, none));
    AvHead h = av_head(E, ws, 12.0); av_every(E, h, 13.0, 500.0);
    E.dev[(size_t) h.dev].group = 1; E.part_g = 2; E.part_t0 = 300000000; E.part_t1 = 330000000;
    E.run_until(501.0);
    bool unknown = false, na = false, again = false; for (auto & c : h.m.changes) { if (c.t > 300 && c.t < 345 && c.to == avail::UNKNOWN) unknown = true; if (c.to == avail::NOT_AVAILABLE) na = true; if (c.t > 330 && c.to == avail::AVAILABLE) again = true; }
    Res r; r.rule = "AV4: the head's line cut 30 s: UNKNOWN during the cut, never NOT AVAILABLE; AVAILABLE again after it";
    r.pass = unknown && !na && again; r.measures = fmt("{\"changes\": %s}", av_log(h).c_str()); return done(E, r);
}

// ---------------------------------------------------------------- 03.10's case (directory-spec 13): relays from cards
// RL1: 600 members, 10% with a relay offer, every member asking dial-backs: 300 s in, every honest member's `dir relays`
// (its swarm's cards with field 14) gives >= 8 candidates, every one on an open device (reachable); and every verdict matches
// the asker's router (open: reachable; cone or strict: not)
static Res c_rl1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 600); World w; HostileSw none;
    const double open_share = o.c_open / std::max(1e-9, o.c_open + o.c_cone + o.c_strict);   // v12 (round 328): "10% relays" are 10% of the members with the offer on a reachable door: drawn among the open devices (a relay behind a cone or strict router is none: DIR-I25), the router classes unchanged
    for (int j = 0; j < S; j++) { const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.dialback = true; c.relay_offer = E.dev[(size_t) d].cls == OPEN && E.rng.u() < std::min(1.0, 0.10 / std::max(1e-9, open_share)); c.reachable = false; w.members.push_back(E.add_node(d, c)); }
    for (int i : w.members) { for (int k = 0; k < 8; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].key); E.vn[(size_t) i].p->set_dialback_asker(true); E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); }
    int n = 0, enough = 0, all_open = 0, fewest = 1 << 30; int verdicts = 0, right = 0, offering = 0, offering_open = 0;
    E.at(300.0, [&] { for (int i : w.members) { if (!E.dev[(size_t) E.vn[(size_t) i].dev].online) continue; n++; const auto rl = E.vn[(size_t) i].p->relays(16);
            bool open = true; for (auto & x : rl) { auto it = E.by_key.find(x.first); if (it == E.by_key.end() || E.dev[(size_t) E.vn[(size_t) it->second].dev].cls != OPEN) open = false; }
            enough += rl.size() >= 8; all_open += open; fewest = std::min(fewest, (int) rl.size());
            auto & db = E.vn[(size_t) i].p->dialback(); if (db.has_verdict()) { verdicts++; right += db.reachable(E.ts()) == (E.dev[(size_t) E.vn[(size_t) i].dev].cls == OPEN); }
            if (E.vn[(size_t) i].p->conf().relay_offer) { offering++; offering_open += E.dev[(size_t) E.vn[(size_t) i].dev].cls == OPEN; } } });
    E.run_until(301.0);
    Res r; r.rule = "RL1: 600 members, 10% relays, every member asking dial-backs: at 300 s every member's dir relays gives >= 8 candidates, every one reachable (open), and every dial-back verdict matches its asker's router (DIR-I24, DIR-I25)";
    r.pass = n > 0 && enough == n && all_open == n && verdicts > 0 && right == verdicts;
    r.measures = fmt("{\"members\": %d, \"with_8\": %d, \"all_reachable\": %d, \"fewest\": %d, \"verdicts\": %d, \"verdicts_right\": %d, \"relays_offered\": %d, \"relays_open\": %d}", n, enough, all_open, fewest == (1 << 30) ? 0 : fewest, verdicts, right, offering, offering_open);
    return done(E, r);
}

// ---------------------------------------------------------------- 09.2's cases (directory-spec 14): the directory by unit
// UN5 (14.9): a model of 10 units, 12 members in each unit's swarm; a member X holding the run of units 2-4 (three DirNodes of
// one key on one open device, each with 8 contacts of its unit's swarm) and a member Y claiming a run of 9 units (units 0-8);
// a head on one device observing the 10 units. At 180 s: each of X's DirNodes joined (an active neighbour), X's card held by
// every member of swarms 2-4 and by none of the others, Y's by no node at all (run_big counted), and the head holds and has
// measured X in units 2-4 only (UN-I4); X's bytes a second beside a one-swarm member's (reported: DIR-I2 at 8 swarms is not
// shown by 3)
static Res c_un5(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 12), K = 10; HostileSw none; std::vector<World> ws;
    for (int u = 0; u < K; u++) ws.push_back(make_swarm(E, (uint16_t) u, S, 0, 0, none));
    auto run = [&](int first, int span) { const int d = E.add_dev(OPEN); std::vector<int> v; std::string key;
        for (int u = first; u < first + span && u < K; u++) { NodeConf c; c.block = (uint16_t) u; c.run0 = (uint16_t) first; c.span = (uint8_t) span; c.reachable = true;
            const int i = E.add_node(d, c, false, key); if (key.empty()) key = E.vn[(size_t) i].key; v.push_back(i);
            for (int k = 0; k < 8; k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) ws[(size_t) u].members[(size_t) E.rng.below(ws[(size_t) u].members.size())]].key); }
        for (size_t j = 0; j < v.size(); j++) { const int i = v[j]; E.at(15.0 + 0.1 * (double) j, [&E, i] { E.publish(i); }); }
        return v; };
    const std::vector<int> X = run(2, 3), Y = run(0, 9);
    AvHead h = av_head(E, ws, 12.0);
    E.run_until(180.0); E.finish();
    const std::string XK = E.vn[(size_t) X[0]].key, YK = E.vn[(size_t) Y[0]].key;
    bool joined = true; for (int i : X) if (!E.vn[(size_t) i].p->joined() || E.vn[(size_t) i].p->swarm().active_n() < 1) joined = false;
    int of_run = 0, in_run = 0, outside = 0, y_held = 0; uint64_t big = 0; double one_sent = 0; int one_n = 0;
    for (int u = 0; u < K; u++) for (int i : ws[(size_t) u].members) { const auto & v = E.vn[(size_t) i].p->view(); const bool has = v.count(XK) > 0;
        if (u >= 2 && u <= 4) { of_run++; in_run += has; } else outside += has; y_held += v.count(YK) > 0; big += E.vn[(size_t) i].p->run_big();
        if (u == 0) { one_sent += E.dev[(size_t) E.vn[(size_t) i].dev].sent; one_n++; } }
    for (int i : h.nodes) y_held += E.vn[(size_t) i].p->view().count(YK) > 0;
    for (int i : X) y_held += E.vn[(size_t) i].p->view().count(YK) > 0;
    int head_in = 0, head_out = 0;
    for (int u = 0; u < K; u++) { DirNode & H = *E.vn[(size_t) h.nodes[(size_t) u]].p; const auto P = H.ranked();
        const bool r = std::find(P.begin(), P.end(), XK) != P.end() && H.view().count(XK) > 0 && H.observer().rtt(XK) >= 0;
        if (u >= 2 && u <= 4) head_in += r; else head_out += H.view().count(XK) > 0; }
    const double xs = E.dev[(size_t) E.vn[(size_t) X[0]].dev].sent / 180.0, xr = E.dev[(size_t) E.vn[(size_t) X[0]].dev].recv / 180.0, os = one_n ? one_sent / one_n / 180.0 : 0;
    Res r; r.rule = "UN5: a run of units 2-4 joins those three swarms (each DirNode an active neighbour), its card at every member of swarms 2-4 and at none of the others; a run of 9 units held by nobody (run_big counted); the head holds and measured it in units 2-4 only (UN-I4)";
    r.pass = joined && of_run > 0 && in_run == of_run && outside == 0 && y_held == 0 && big > 0 && head_in == 3 && head_out == 0;
    r.measures = fmt("{\"x_joined_all\": %s, \"swarms_2_4_members\": %d, \"holding_x\": %d, \"others_holding_x\": %d, \"holding_y\": %d, \"run_big\": %llu, \"head_units_with_x\": %d, \"head_other_units_with_x\": %d, \"x_sent_Bps\": %.0f, \"x_recv_Bps\": %.0f, \"one_swarm_member_sent_Bps\": %.0f}",
        joined ? "true" : "false", of_run, in_run, outside, y_held, (unsigned long long) big, head_in, head_out, xs, xr, os);
    return done(E, r);
}
// ---------------------------------------------------------------- v50i (round 983; directory-spec 10.17.5): the look's cases, WRITTEN, NOT RUN
// A look is mt-node's host around cores the emulator has: the table is the same one (dirlook::Table, dir-proto.h), a look's own core
// is a head's node (member off) with a key cap of its own, started by `want` and let go by `unwant`, as r983_core_look and
// r983_core_free do. What the emulator cannot show is the host's files and its line (test_dirlocal.py L14). Named: the emulator's
// one random stream moves when a node is added, so "a look changes no want's trace" is checked by what a look may not touch (HF6)
struct HfLooks { dirlook::Table T; std::map<std::string, int> node; std::set<int> on; uint64_t ended = 0; };   // a core's name -> its node
static int hf_node(Emu & E, KeyCap * kc, int dev, uint16_t block, const World * w, int contacts = 3) {   // a look's own core (kc) or a want's (kc null: the device's)
    NodeConf c; c.block = block; c.member = false; const int i = E.add_node(dev, c, true); if (kc) E.vn[(size_t) i].p->set_key_cap(kc, 100000 + i);
    for (int k = 0; w && k < contacts && !w->members.empty(); k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) w->members[(size_t) E.rng.below(w->members.size())]].key);
    return i;
}
static int hf_ask(Emu & E, HfLooks & L, const std::string & blk, const std::vector<std::string> & cores, const std::map<std::string, uint16_t> & label) {   // the line's asking: a look started, renewed or refused
    std::vector<std::string> fresh; const int r = L.T.ask(E.ts(), blk, cores, fresh);
    if (r == 1) for (auto & c : fresh) { auto n = L.node.find(c); if (n == L.node.end()) continue; E.vn[(size_t) n->second].p->want(E.ts(), label.at(c), 3); E.drain(n->second); L.on.insert(n->second); }
    return r;
}
static void hf_end(Emu & E, HfLooks & L, const std::string & blk) { std::vector<std::string> freed; if (!L.T.end(blk, freed)) return; L.ended++;
    for (auto & c : freed) { auto n = L.node.find(c); if (n == L.node.end() || !L.on.count(n->second)) continue; E.vn[(size_t) n->second].p->unwant(E.ts()); E.drain(n->second); L.on.erase(n->second); } }
static void hf_every(Emu & E, HfLooks & L, double from, double to) { for (double t = from; t <= to; t += 0.5) E.at(t, [&E, &L] { for (auto & b : L.T.due(E.ts())) hf_end(E, L, b); }); }
static bool hf_observing(const DirOut & m) { if (m.raw || m.bytes.empty()) return false; const uint8_t ty = (uint8_t) m.bytes[0]; return ty == view::F_OBSERVE || ty == view::F_SAMPLE || ty == view::F_MPING; }
static int hf_cards(Emu & E, int i, const World & w) { int n = 0; for (int m : w.members) n += E.vn[(size_t) i].p->view().count(E.vn[(size_t) m].key) > 0; return n; }
// HF1: a look's core beside a want's heads on one swarm: it joins and holds members' cards; it sends no frame type they do not
static Res c_hf1(const Opt & o) {
    KeyCap lk; Emu E(o, o.seed); const int S = def(o.nodes, 60), H = def(o.heads, 5); HostileSw none; World w = make_swarm(E, 0, S, 0, H, none);
    HfLooks L; const int d = E.add_dev(OPEN), x = hf_node(E, &lk, d, 0, &w); L.node["b0"] = x; std::set<int> heads(w.heads.begin(), w.heads.end());
    std::set<int> ty_look, ty_head; uint64_t n_look = 0;
    E.on_out = [&](int i, const DirOut & m) { if (m.raw || m.bytes.empty()) return; if (i == x) { ty_look.insert((uint8_t) m.bytes[0]); n_look++; } else if (heads.count(i)) ty_head.insert((uint8_t) m.bytes[0]); };
    int r0 = -9; E.at(12.0, [&] { r0 = hf_ask(E, L, "blk0", { "b0" }, { { "b0", 0 } }); }); hf_every(E, L, 12.5, 120.0);
    E.run_until(120); int extra = 0; for (int t : ty_look) extra += !ty_head.count(t);
    const int held = hf_cards(E, x, w); int head_min = S; for (int h : w.heads) head_min = std::min(head_min, hf_cards(E, h, w));
    Res r; r.rule = "HF1 (directory-spec 10.17.5): a look's own core, started through the looks' table beside a want's heads of the same swarm, holds members' cards at 120 s as a head does, counts them in the looks' key cap and none in its device's, and sent no frame type the heads did not send";
    r.pass = r0 == 1 && held > 0 && head_min > 0 && extra == 0 && n_look > 0 && E.kcap[d].held.empty() && !lk.held.empty() && L.T.looks.size() == 1;
    r.measures = fmt("{\"asked\": %d, \"look_cards\": %d, \"heads_cards_least\": %d, \"look_frames\": %llu, \"look_frame_types\": %zu, \"head_frame_types\": %zu, \"types_only_the_look_sent\": %d, \"device_cap_keys\": %zu, \"looks_cap_keys\": %zu}",
                     r0, held, head_min, (unsigned long long) n_look, ty_look.size(), ty_head.size(), extra, E.kcap[d].held.size(), lk.held.size());
    return done(E, r);
}
// HF2: two looks, a third refused: the third block's node never sends; five cores refused by the table
static Res c_hf2(const Opt & o) {
    KeyCap lk; Emu E(o, o.seed); const int S = def(o.nodes, 30); HostileSw none; std::vector<World> ws; for (int b = 0; b < 3; b++) ws.push_back(make_swarm(E, (uint16_t) b, S, 0, 0, none));
    HfLooks L; const int d = E.add_dev(OPEN); int x[3]; for (int b = 0; b < 3; b++) { x[b] = hf_node(E, &lk, d, (uint16_t) b, &ws[(size_t) b]); L.node["b" + std::to_string(b)] = x[b]; }
    uint64_t sent[3] = { 0, 0, 0 }; E.on_out = [&](int i, const DirOut & m) { if (m.bytes.empty()) return; for (int b = 0; b < 3; b++) if (i == x[b]) sent[b]++; };
    const std::map<std::string, uint16_t> lab = { { "b0", 0 }, { "b1", 1 }, { "b2", 2 } }; int r[3] = { -9, -9, -9 };
    E.at(12.0, [&] { r[0] = hf_ask(E, L, "blk0", { "b0" }, lab); }); E.at(12.1, [&] { r[1] = hf_ask(E, L, "blk1", { "b1" }, lab); }); E.at(12.2, [&] { r[2] = hf_ask(E, L, "blk2", { "b2" }, lab); });
    hf_every(E, L, 12.5, 120.0); E.run_until(120);
    dirlook::Table T2; std::vector<std::string> fr; const int a3 = T2.ask(1.0, "A", { "a", "b", "c" }, fr), b2 = T2.ask(1.0, "B", { "d", "e" }, fr), b1 = T2.ask(1.0, "B", { "c", "d" }, fr);   // (the table alone: 3 cores, then 2 more refused, then 1 more and one shared taken)
    Res rr; rr.rule = "HF2 (directory-spec 10.17.5, DIR-I153): two looks started, a third refused with nothing started: its block's node sent no datagram in 120 s; the two looks' cores hold cards; a look that would make five cores is refused, one that makes four with a shared core is taken";
    rr.pass = r[0] == 1 && r[1] == 1 && r[2] == -1 && sent[2] == 0 && sent[0] > 0 && sent[1] > 0 && hf_cards(E, x[0], ws[0]) > 0 && hf_cards(E, x[1], ws[1]) > 0 && E.vn[(size_t) x[2]].p->view().empty() && a3 == 1 && b2 == -2 && b1 == 1 && L.T.looks.size() == 2;
    rr.measures = fmt("{\"asked\": [%d, %d, %d], \"sent\": [%llu, %llu, %llu], \"cards\": [%d, %d, %zu], \"table_3_then_2_then_shared\": [%d, %d, %d]}", r[0], r[1], r[2], (unsigned long long) sent[0], (unsigned long long) sent[1], (unsigned long long) sent[2],
                      hf_cards(E, x[0], ws[0]), hf_cards(E, x[1], ws[1]), E.vn[(size_t) x[2]].p->view().size(), a3, b2, b1);
    return done(E, rr);
}
// HF3: a look ends by itself 600 s after its last asking: no OBSERVE, SAMPLE or MPING from its core after, as a dropped want's
static Res c_hf3(const Opt & o) {
    KeyCap lk; Emu E(o, o.seed); const int S = def(o.nodes, 40); HostileSw none; World w0 = make_swarm(E, 0, S, 0, 0, none), w1 = make_swarm(E, 1, S, 0, 0, none);
    HfLooks L; const int d = E.add_dev(OPEN), x = hf_node(E, &lk, d, 0, &w0), y = hf_node(E, &lk, d, 1, &w1); L.node["b0"] = x; L.node["b1"] = y;
    const int d2 = E.add_dev(OPEN), z = hf_node(E, nullptr, d2, 0, &w0);   // the want beside them, dropped at 612 s
    const std::map<std::string, uint16_t> lab = { { "b0", 0 }, { "b1", 1 } };
    uint64_t xb = 0, xa = 0, yb = 0, ym = 0, ya = 0, zb = 0, za = 0;   // before / (y: between) / after: the observing frames each sent
    E.on_out = [&](int i, const DirOut & m) { if (!hf_observing(m)) return; const double t = E.ts(); if (i == x) (t <= 612.0 ? xb : t > 614.0 ? xa : xb)++; else if (i == z) (t <= 612.0 ? zb : t > 614.0 ? za : zb)++; else if (i == y) { if (t <= 612.0) yb++; else if (t > 614.0 && t <= 900.0) ym++; else if (t > 914.0) ya++; } };
    E.at(12.0, [&] { hf_ask(E, L, "blk0", { "b0" }, lab); hf_ask(E, L, "blk1", { "b1" }, lab); E.vn[(size_t) z].p->want(E.ts(), 0, 3); E.drain(z); });
    int again = -9; E.at(300.0, [&] { again = hf_ask(E, L, "blk1", { "b1" }, lab); }); E.at(612.0, [&] { E.vn[(size_t) z].p->unwant(E.ts()); E.drain(z); });
    size_t looks_650 = 9, looks_950 = 9; E.at(650.0, [&] { looks_650 = L.T.looks.size(); }); E.at(950.0, [&] { looks_950 = L.T.looks.size(); });
    hf_every(E, L, 12.5, 960.0); E.run_until(960);
    Res r; r.rule = "HF3 (directory-spec 10.17.5, DIR-I153): a look asked once at 12 s ends at 612 s: its core sends no OBSERVE, SAMPLE or MPING after 614 s, as the want dropped at 612 s beside it; a look asked again at 300 s observes until 900 s and sends none after 914 s; the table holds one look at 650 s and none at 950 s";
    r.pass = again == 0 && xb > 0 && zb > 0 && yb > 0 && xa == 0 && za == 0 && ym > 0 && ya == 0 && looks_650 == 1 && looks_950 == 0 && L.ended == 2;
    r.measures = fmt("{\"asked_again\": %d, \"once\": {\"before\": %llu, \"after_614\": %llu}, \"dropped_want\": {\"before\": %llu, \"after_614\": %llu}, \"renewed\": {\"before\": %llu, \"614_to_900\": %llu, \"after_914\": %llu}, \"looks_at_650\": %zu, \"looks_at_950\": %zu}",
                     again, (unsigned long long) xb, (unsigned long long) xa, (unsigned long long) zb, (unsigned long long) za, (unsigned long long) yb, (unsigned long long) ym, (unsigned long long) ya, looks_650, looks_950);
    return done(E, r);
}
// HF4: the block is wanted during its look (the look ends, the want's core is a new one) and dropped after it
static Res c_hf4(const Opt & o) {
    KeyCap lk; Emu E(o, o.seed); const int S = def(o.nodes, 60); HostileSw none; World w = make_swarm(E, 0, S, 0, 0, none);
    HfLooks L; const int d = E.add_dev(OPEN), x = hf_node(E, &lk, d, 0, &w), wn = hf_node(E, nullptr, d, 0, &w); L.node["b0"] = x;   // wn: the core as it is made again for the want (the device's key cap, an empty store)
    uint64_t x_after = 0, w_before = 0, w_mid = 0, w_after = 0;
    E.on_out = [&](int i, const DirOut & m) { if (!hf_observing(m)) return; const double t = E.ts(); if (i == x && t > 102.0) x_after++; if (i == wn) (t < 100.0 ? w_before : t <= 200.0 ? w_mid : t > 202.0 ? w_after : w_mid)++; };
    E.at(12.0, [&] { hf_ask(E, L, "blk0", { "b0" }, { { "b0", 0 } }); });
    size_t looks_want = 9; int look_cards = -1, want_cards = -1;
    E.at(100.0, [&] { look_cards = hf_cards(E, x, w); hf_end(E, L, "blk0"); looks_want = L.T.looks.size(); E.vn[(size_t) wn].p->want(E.ts(), 0, 3); E.drain(wn); });   // `dir want`: the look ends, the new core observes
    E.at(199.0, [&] { want_cards = hf_cards(E, wn, w); }); E.at(200.0, [&] { E.vn[(size_t) wn].p->unwant(E.ts()); E.drain(wn); });   // `dir drop`: no look comes back
    hf_every(E, L, 12.5, 260.0); E.run_until(260);
    Res r; r.rule = "HF4 (directory-spec 10.17.5, DIR-I154): a block wanted at 100 s during its look: the look ends there, its core sends no observing frame after 102 s, the want's new core (silent before) holds members' cards at 199 s; dropped at 200 s: no observing frame from it after 202 s and no look in the table";
    r.pass = look_cards > 0 && looks_want == 0 && x_after == 0 && w_before == 0 && w_mid > 0 && want_cards > 0 && w_after == 0 && L.T.looks.empty() && E.kcap[d].blocks(E.vn[(size_t) w.members[0]].key) <= 1;
    r.measures = fmt("{\"look_cards_at_100\": %d, \"looks_after_the_want\": %zu, \"look_observing_after_102\": %llu, \"want_observing\": {\"before_100\": %llu, \"100_to_200\": %llu, \"after_202\": %llu}, \"want_cards_at_199\": %d}",
                     look_cards, looks_want, (unsigned long long) x_after, (unsigned long long) w_before, (unsigned long long) w_mid, (unsigned long long) w_after, want_cards);
    return done(E, r);
}
// HF5: a look at a swarm of none: "searched, none" by 12.10's rule, and its searches at 12.10's pace
static Res c_hf5(const Opt & o) {
    KeyCap lk; const Opt oo = av_opt(o); Emu E(oo, o.seed); av_dht(E, o);
    HfLooks L; const int d = E.add_dev(OPEN), x = hf_node(E, &lk, d, 7, nullptr); L.node["b7"] = x;
    E.at(12.0, [&] { hf_ask(E, L, "blk7", { "b7" }, { { "b7", 7 } }); for (double t = 13.0; t <= 595.0; t += 290.0) E.at(t, [&] { hf_ask(E, L, "blk7", { "b7" }, { { "b7", 7 } }); }); });   // (asked again: alive to the end)
    static const avail::Conf ac; double t_none = -1; int none_end = 0;
    for (double t = 13.0; t <= 600.0; t += 1.0) E.at(t, [&] { const avail::Block b = E.vn[(size_t) x].p->avail_block(E.ts(), ac); E.drain(x); if (b.searched_none && t_none < 0) t_none = E.ts(); none_end = b.searched_none ? 1 : 0; });
    hf_every(E, L, 12.5, 600.0); E.run_until(600.5);
    const std::string st = E.vn[(size_t) x].p->stat(); const size_t at = st.find("failed="); const long failed = at == std::string::npos ? -1 : atol(st.c_str() + at + 7);
    Res r; r.rule = "HF5 (directory-spec 10.17.5 and 12.10): a look at a block nobody holds, the DHT on: its core says `searched, none` within 150 s of its start and still at 600 s, holds no card, and failed at most 8 fresh searches in 600 s (the figures are first guesses: never run)";
    r.pass = t_none > 0 && t_none <= 162.0 && none_end == 1 && E.vn[(size_t) x].p->view().empty() && failed >= 1 && failed <= 8 && L.T.looks.size() == 1;
    r.measures = fmt("{\"searched_none_at\": %.1f, \"none_at_600\": %d, \"failed_searches\": %ld, \"cards\": %zu}", t_none, none_end, failed, E.vn[(size_t) x].p->view().size());
    return done(E, r);
}
// HF6: sixty-four wanted cores and two looks on one device: nothing of a looked swarm in a wanted core or in the device's key cap
static Res c_hf6(const Opt & o) {
    KeyCap lk; Emu E(o, o.seed); const int S = def(o.nodes, 12), NB = 64; HostileSw none; std::vector<World> ws; for (int b = 0; b < NB + 2; b++) ws.push_back(make_swarm(E, (uint16_t) b, S, 0, 0, none));
    const int d = E.add_dev(OPEN); std::vector<int> wn;
    for (int b = 0; b < NB; b++) { const int i = hf_node(E, nullptr, d, (uint16_t) b, &ws[(size_t) b]); wn.push_back(i); E.at(12.0 + 0.01 * b, [&E, i, b] { E.vn[(size_t) i].p->want(E.ts(), (uint16_t) b, 3); E.drain(i); }); }
    HfLooks L; const int x = hf_node(E, &lk, d, (uint16_t) NB, &ws[(size_t) NB]), y = hf_node(E, &lk, d, (uint16_t) (NB + 1), &ws[(size_t) NB + 1]); L.node["x"] = x; L.node["y"] = y;
    const std::map<std::string, uint16_t> lab = { { "x", (uint16_t) NB }, { "y", (uint16_t) (NB + 1) } };
    E.at(13.0, [&] { hf_ask(E, L, "blkx", { "x" }, lab); hf_ask(E, L, "blky", { "y" }, lab); }); hf_every(E, L, 13.5, 120.0);
    E.run_until(120);
    std::set<std::string> looked; for (int b = NB; b < NB + 2; b++) for (int m : ws[(size_t) b].members) looked.insert(E.vn[(size_t) m].key);
    int leaked = 0, joined = 0, in_dev_cap = 0, in_look_cap = 0, own_in_look = 0;
    for (int i : wn) { const auto & v = E.vn[(size_t) i].p->view(); joined += !v.empty(); for (auto & kv : v) leaked += looked.count(kv.first) > 0; }
    for (auto & k : looked) { in_dev_cap += E.kcap[d].blocks(k) > 0; in_look_cap += lk.blocks(k) > 0; }
    for (int b = 0; b < NB; b++) for (int m : ws[(size_t) b].members) own_in_look += lk.blocks(E.vn[(size_t) m].key) > 0;
    Res r; r.rule = "HF6 (directory-spec 10.17.5, DIR-I151, DIR-I153): 64 wanted cores and two looks on one device: at 120 s every wanted core holds a card, none holds a key of a looked swarm, the device's key cap counts no key of a looked swarm and the looks' cap no key of a wanted one, and both looks hold cards";
    r.pass = joined == NB && leaked == 0 && in_dev_cap == 0 && own_in_look == 0 && in_look_cap > 0 && hf_cards(E, x, ws[(size_t) NB]) > 0 && hf_cards(E, y, ws[(size_t) NB + 1]) > 0 && L.T.looks.size() == 2;
    r.measures = fmt("{\"wanted_cores\": %d, \"wanted_cores_with_a_card\": %d, \"looked_keys_in_a_wanted_core\": %d, \"looked_keys_in_the_device_cap\": %d, \"looked_keys_in_the_looks_cap\": %d, \"wanted_keys_in_the_looks_cap\": %d, \"look_cards\": [%d, %d]}",
                     NB, joined, leaked, in_dev_cap, in_look_cap, own_in_look, hf_cards(E, x, ws[(size_t) NB]), hf_cards(E, y, ws[(size_t) NB + 1]));
    return done(E, r);
}
// UN4 (14.9): the adviser over units. A model of 12 units (100 MB each); unit u's holders 0, 4, 0, 1, 4, 3, 3, 3, 5, 2, 3, 2,
// each on a network of its own; the adviser's device holds the run of units 5-7 (given to the adviser as held: its member and
// its head are two emulated devices, named) and a share of 1,000 MB; the DHT on (a unit with none reached is NOT AVAILABLE once
// its fresh search found none). At 240 s the head's own counts (avail_block, every 0.5 s from 13 s) go to mt-advice.h: exactly
// units 0, 2, 3, 9, 11, 10 and 4 taken (4, adjacent to the held run, before 1, as thin); the same counts without the template
// take unit 1 in its place
static Res c_un4(const Opt & o) {
    const Opt oo = av_opt(o); Emu E(oo, o.seed); av_dht(E, o); const int K = 12; const int holders[K] = { 0, 4, 0, 1, 4, 3, 3, 3, 5, 2, 3, 2 };
    std::vector<World> ws; int asn = 500;
    for (int u = 0; u < K; u++) { World w;
        for (int j = 0; j < holders[u]; j++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = asn++; NodeConf c; c.block = (uint16_t) u; c.reachable = true; w.members.push_back(E.add_node(d, c)); }
        for (int i : w.members) { for (int j : w.members) if (j != i) E.vn[(size_t) i].p->contact(E.vn[(size_t) j].key); E.at(E.rng.range(0, 10), [&E, i] { E.publish(i); }); }
        ws.push_back(w); }
    AvHead h; h.dev = E.add_dev(OPEN); h.m.setup(h.ac);   // (av_head's, for swarms that may be empty)
    for (int u = 0; u < K; u++) { NodeConf c; c.block = (uint16_t) u; c.member = false; const int i = E.add_node(h.dev, c, true); h.nodes.push_back(i);
        for (int k = 0; k < 3 && !ws[(size_t) u].members.empty(); k++) E.vn[(size_t) i].p->contact(E.vn[(size_t) ws[(size_t) u].members[(size_t) E.rng.below(ws[(size_t) u].members.size())]].key);
        E.at(12.0 + 0.01 * (double) u, [&E, i, u] { E.vn[(size_t) i].p->want(E.ts(), (uint16_t) u, 3); E.drain(i); }); }
    av_every(E, h, 13.0, 240.0);
    std::vector<avail::Block> last; E.at(240.2, [&E, &h, &last] { last.clear(); for (int i : h.nodes) last.push_back(E.vn[(size_t) i].p->avail_block(E.ts(), h.ac)); });
    E.run_until(241.0);
    advice::Model m; m.model = std::string(32, 'e'); m.unknown = false; m.units = true; std::map<advice::Key, advice::Part> parts; std::set<advice::Key> held; std::string counts = "[";
    for (int u = 0; u < K && (size_t) u < last.size(); u++) { const uint16_t f = (uint16_t) (1 + 4 * u), l = (uint16_t) (f + 3); advice::Part p; p.size_mb = 100; p.manifest = "unit.json"; parts[advice::Key(m.model, f, l)] = p;
        const avail::Block & a = last[(size_t) u]; advice::Blk b; b.first = f; b.last = l; b.reached = a.reached; b.nets = a.reached_nets; b.nearby = a.nearby; b.claimed_room = a.claimed_room; b.measured = a.measured; b.searched_none = a.searched_none; m.blocks.push_back(b);
        counts += fmt("%s[%d, %d, %d]", u ? ", " : "", a.reached, a.reached_nets, a.searched_none ? 1 : 0);
        if (u >= 5 && u <= 7) held.insert(advice::Key(m.model, f, l)); }
    counts += "]";
    auto took = [&](bool un) { advice::Model x = m; x.units = un; advice::Advice a; a.setup(advice::Conf()); a.update({ x }, held, parts, 1000, 0); std::vector<int> v; for (auto & e : a.entries()) if (e.take) v.push_back((e.first - 1) / 4); std::sort(v.begin(), v.end()); return v; };
    const std::vector<int> with = took(true), without = took(false);
    int kc_without = 0; { advice::Model x = m; x.units = false; advice::Advice a; a.setup(advice::Conf()); a.update({ x }, held, parts, 1000, 0); kc_without = a.key_cap; }   // v46 (round 800, 3a.5b): the cut counted
    auto list = [](const std::vector<int> & v) { std::string s = "["; for (size_t i = 0; i < v.size(); i++) s += fmt("%s%d", i ? ", " : "", v[i]); return s + "]"; };
    Res r; r.rule = "UN4: 12 units, holders 0,4,0,1,4,(held x3),5,2,3,2, the run 5-7 held, a share of 1,000 MB: the head's own counts fill units 0,2,3,9,11,10 and 4 (4, adjacent to the held run, before 1, as thin); without the template (each block a run: 3 held) the fill stops at K_MAX 8 runs: units 0,2,3,9 and 11 (v46, round 800, 3a.5b; v45 took 1 and 10 too: 10 blocks)";
    r.pass = with == std::vector<int>({ 0, 2, 3, 4, 9, 10, 11 }) && without == std::vector<int>({ 0, 2, 3, 9, 11 });   // (v46, round 800: 3a.5b's K_MAX runs, DIR-I87)
    r.measures = fmt("{\"counts_reached_nets_none\": %s, \"taken\": %s, \"taken_without_template\": %s, \"key_cap_without_template\": %d}", counts.c_str(), list(with).c_str(), list(without).c_str(), kc_without);
    return done(E, r);
}

// ---------------------------------------------------------------- round 922: directory-spec 5c.19's cases RB1-RB5 (11.3)
// D-04's world (200 members changing a card a minute; 10 heads, each given three distinct members as its sources at 12 s, a test
// switch, as D-04's; nobody dies unless the case says). The heads' steps are read after each (on_in, on_tick_done, test_took: READS
// only, nothing of the world changes). Each case is run with --recover 0 as its control, so it can fail.
struct RbW { World w; std::vector<int> ranked_by; std::vector<std::vector<int>> src; };
static RbW rb_world(Emu & E, int S, int H) {
    RbW r; HostileSw none; r.w = make_swarm(E, 0, S, 0, 0, none, -1, 60); r.ranked_by = r.w.members;
    for (int h = 0; h < H; h++) {
        std::vector<int> src; while ((int) src.size() < 3) { const int m = r.w.members[(size_t) E.rng.below(r.w.members.size())]; if (std::find(src.begin(), src.end(), m) == src.end()) src.push_back(m); }
        const int d = E.add_dev(-1); NodeConf c; c.block = 0; c.member = false; const int i = E.add_node(d, c, true);
        std::vector<std::string> sk; for (int s : src) sk.push_back(E.vn[(size_t) s].key);
        E.at(12.0 + 0.01 * h, [&E, i, sk] { E.vn[(size_t) i].p->set_sources(E.ts(), sk); E.vn[(size_t) i].p->want(E.ts(), 0, 3); E.drain(i); });
        r.w.heads.push_back(i); r.src.push_back(src);
    }
    return r;
}
static bool rb_fresh(Emu & E, int h, const std::string & k) { const auto & v = E.vn[(size_t) h].p->view(); auto it = v.find(k); return it != v.end() && it->second.issued + it->second.life >= E.ts(); }   // the head's held(k, 0)
static bool rb_online(Emu & E, const std::string & k) { auto it = E.by_key.find(k); return it != E.by_key.end() && E.dev[(size_t) E.vn[(size_t) it->second].dev].online; }
static bool rb_top(const std::string & b, int & salt, int & n) { if (b.size() < 31 || (uint8_t) b[0] != view::F_TOP) return false; salt = (uint8_t) b[9]; n = (uint8_t) b[30]; return true; }   // a TOP on the wire: its salt, its count (0: a heartbeat)
static std::string rb_list(const std::vector<double> & v) { std::string s = "["; for (size_t i = 0; i < v.size(); i++) s += fmt("%s%.1f", i ? ", " : "", v[i]); return s + "]"; }

// RB1 (B1): from 60 s each head's slot 0 turned every 60 s (Observer::turn_slot, a test switch: 5c's turn at once). Pass: DIR-I109
// at every tick (an oracle: every key of P in a present list, in 5c.4's kept lists, or in a kept list whose slot's source sent no
// TOP of that salt since its leave and whose leave is at most keep_s old or whose salt no present source holds); no key of a
// replaced source's list out of P before its slot's new source's first TOP of that salt or 30 s while its card is held fresh and
// its member online (the gaps: the emulator's own mirror of the leaves, read from the slots' lists, for both arms); the view
// right by sequence within 5 s in 99% of the checks (D-04's rule, from 70 s)
static Res c_rb1(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 10, keep = o.vw.keep_s;
    RbW W = rb_world(E, S, H); const std::set<int> heads(W.w.heads.begin(), W.w.heads.end());
    struct Gap { std::vector<std::string> keys; double t_leave = 0; bool open = false; std::set<std::string> counted; };
    struct HS { std::vector<std::string> src = std::vector<std::string>(3); std::map<int, std::vector<std::string>> lists[3]; Gap gap[3][3]; std::map<std::pair<std::string, int>, double> top; };
    std::map<int, HS> hs; uint64_t i109_checks = 0, i109_bad = 0, kept_bad = 0, gap_out = 0, gap_keys = 0, gaps = 0, gaps_top = 0, gaps_aged = 0; std::string first_bad, first_out;
    auto step = [&](int h, bool tick) {
        HS & X = hs[h]; DirNode & D = *E.vn[(size_t) h].p; view::Observer & ob = D.observer(); const double t = E.ts(); const std::vector<std::string> src = D.sources();
        for (int i = 0; i < 3; i++) {
            if (src[(size_t) i] != X.src[(size_t) i] && !X.src[(size_t) i].empty())   // a leave: each list its source held opens a gap (a source that never answered held none: the older gap stays, its first leave's time)
                for (auto & L : X.lists[i]) if (!L.second.empty() && L.first >= 0 && L.first < 3) { Gap & g = X.gap[i][L.first]; g.keys = L.second; g.t_leave = t; g.open = true; g.counted.clear(); gaps++; gap_keys += L.second.size(); }
            X.src[(size_t) i] = src[(size_t) i]; X.lists[i] = ob.lists_read(i); }
        for (int i = 0; i < 3; i++) for (int s = 0; s < 3; s++) { Gap & g = X.gap[i][s]; if (!g.open) continue;
            auto tp = X.top.find({ src[(size_t) i], s }); if (!src[(size_t) i].empty() && tp != X.top.end() && tp->second > g.t_leave) { g.open = false; gaps_top++; continue; }
            if (t - g.t_leave >= keep) { g.open = false; gaps_aged++; } }
        const std::vector<std::string> P = ob.ranked_all(); const std::set<std::string> Ps(P.begin(), P.end());
        for (int i = 0; i < 3; i++) for (int s = 0; s < 3; s++) { Gap & g = X.gap[i][s]; if (!g.open) continue;
            for (auto & k : g.keys) if (!Ps.count(k) && rb_fresh(E, h, k) && rb_online(E, k) && g.counted.insert(k).second) { gap_out++; if (first_out.empty()) first_out = fmt("t=%.1f head=%d slot=%d salt=%d left=%.1f", t, h, i, s, g.t_leave); } }
        if (!tick) return;
        i109_checks++; std::set<std::string> ok;   // DIR-I109 at the tick
        for (int i = 0; i < 3; i++) for (auto & L : X.lists[i]) ok.insert(L.second.begin(), L.second.end());
        for (auto & k : ob.old_read()) ok.insert(k);
        auto holds = [&](int s) { for (int i = 0; i < 3; i++) { auto it = X.lists[i].find(s); if (!src[(size_t) i].empty() && it != X.lists[i].end() && !it->second.empty()) return true; } return false; };
        for (auto & K : ob.kept_read()) { auto tp = X.top.find({ src[(size_t) K.slot], K.salt }); const bool topped = !src[(size_t) K.slot].empty() && tp != X.top.end() && tp->second > K.t_leave;
            if (topped || (t - K.t_leave > keep && holds(K.salt))) { kept_bad++; continue; } ok.insert(K.keys.begin(), K.keys.end()); }
        for (auto & k : P) if (!ok.count(k)) { i109_bad++; if (first_bad.empty()) first_bad = fmt("t=%.1f head=%d", t, h); break; }
    };
    E.on_in = [&](int to, int from, const std::string & b) { if (!heads.count(to)) return; int salt = 0, n = 0; if (rb_top(b, salt, n) && n >= 1 && salt <= 2) hs[to].top[{ E.vn[(size_t) from].key, salt }] = E.ts(); step(to, false); };
    E.on_tick_done = [&](int i) { if (heads.count(i)) step(i, true); };
    int asked = 0; for (double t = 60; t < 60 + mins * 60; t += 60) E.at(t, [&E, &W, &asked] { for (int h : W.w.heads) { asked++; E.vn[(size_t) h].p->turn_slot(E.ts(), 0); E.drain(h); } });
    int checks = 0, right = 0; for (double t = 70; t <= 60 + mins * 60; t += 10) E.at(t, [&] { for (int h : W.w.heads) { checks++; right += view_right(E, h, W.ranked_by, E.ts(), -1, true); } });
    E.run_until(60 + mins * 60 + 1);
    uint64_t turned = 0, kept_n = 0, aged = 0, hid = 0, nogive = 0; for (int h : W.w.heads) { const view::Observer & b = E.vn[(size_t) h].p->observer(); turned += b.n_turns; kept_n += b.n_b1_kept; aged += b.n_b1_aged; hid += b.n_hiding; nogive += b.n_no_give; }
    Res r; r.rule = "RB1 (5c.19 B1): D-04's world, each head's slot 0 turned every 60 s from 60 s: DIR-I109 at every tick (an oracle), no key of a replaced source's list out of P before its slot's new source's first TOP of that salt or 30 s while its card is held fresh and its member online, the view right by sequence within 5 s in >= 99% of the checks (from 70 s)";
    r.pass = i109_checks > 0 && i109_bad == 0 && kept_bad == 0 && gap_out == 0 && checks > 0 && right * 100 >= 99 * checks;
    r.measures = fmt("{\"turns_asked\": %d, \"turns\": %llu, \"gaps\": %llu, \"gap_keys\": %llu, \"gaps_ended_top\": %llu, \"gaps_ended_30s\": %llu, \"gap_out\": %llu, \"first_gap_out\": \"%s\", \"i109_checks\": %llu, \"i109_bad\": %llu, \"kept_bad\": %llu, \"first_i109_bad\": \"%s\", \"b1_kept\": %llu, \"b1_aged\": %llu, \"hiding\": %llu, \"no_give\": %llu, \"checks\": %d, \"right\": %d}",
        asked, (unsigned long long) turned, (unsigned long long) gaps, (unsigned long long) gap_keys, (unsigned long long) gaps_top, (unsigned long long) gaps_aged, (unsigned long long) gap_out, first_out.c_str(), (unsigned long long) i109_checks,
        (unsigned long long) i109_bad, (unsigned long long) kept_bad, first_bad.c_str(), (unsigned long long) kept_n, (unsigned long long) aged, (unsigned long long) hid, (unsigned long long) nogive, checks, right);
    return done(E, r);
}

// RB2 (B2): at 60 s the three sources of every head crash at once. Pass: every head empties its three slots at one moment (its
// three sources leave their slots at one step), within 26 s of their last word (the last TOP of one of them, a heartbeat
// included), has three answering again at 110 s, and makes no other B2 (one B2 a head over the run)
static Res c_rb2(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 4;
    RbW W = rb_world(E, S, H); const std::set<int> heads(W.w.heads.begin(), W.w.heads.end());
    // round 922b: the oracle mended. Round 922's counted a leave from the head's first tick, before its sources were set at 12 s, so it
    // took all three as left at once there. Now the three are the sources each head holds at 60 s, read just before the crash, and only
    // their leaves after it count; their last word is the last TOP the head took from them. Read only, a head each (heads_read): that
    // word, each leave's time and whether B2 made it, the B2's time, the first control MPING, the first SAMPLE (a draw) and the first
    // datagram taken from another key after the crash, the slots 5c's 30-s rule replaced, the answering at 110 s
    struct HS { std::vector<std::string> at60; std::map<std::string, double> left, top; double word = -1, heard1 = -1, ctl1 = -1, draw1 = -1; int ans110 = -1; bool armed = false; std::vector<std::string> how; };
    std::map<int, HS> hs; int differ12 = 0;
    E.at(60.0, [&E, &W, &hs, &differ12] {
        for (size_t j = 0; j < W.w.heads.size(); j++) { const int h = W.w.heads[j]; HS & X = hs[h]; X.at60 = E.vn[(size_t) h].p->sources(); std::set<std::string> a, b;
            for (auto & k : X.at60) if (!k.empty()) { a.insert(k); X.left[k] = -1; }
            for (int s : W.src[j]) b.insert(E.vn[(size_t) s].key);
            if (a != b) differ12++; X.armed = true; }
        for (auto & src : W.src) for (int s : src) E.go_off(E.vn[(size_t) s].dev, false); });
    auto step = [&](int h) { HS & X = hs[h]; if (!X.armed) return; const view::Observer & ob = E.vn[(size_t) h].p->observer(); const std::vector<std::string> src = E.vn[(size_t) h].p->sources(); const double t = E.ts();
        for (auto & kv : X.left) if (kv.second < 0 && std::find(src.begin(), src.end(), kv.first) == src.end()) { kv.second = t; X.how.push_back(ob.n_b2 > 0 && ob.last_b2() == t ? "b2" : "other"); } };
    E.on_in = [&](int to, int from, const std::string & b) { if (!heads.count(to)) return; HS & X = hs[to]; const std::string & fk = E.vn[(size_t) from].key; int salt = 0, n = 0;
        if (rb_top(b, salt, n) && salt <= 2) X.top[fk] = E.ts();
        if (X.armed && X.heard1 < 0 && !X.left.count(fk)) X.heard1 = E.ts();
        step(to); };
    E.on_tick_done = [&](int i) { if (heads.count(i)) step(i); };
    E.on_out = [&](int i, const DirOut & m) { if (!heads.count(i) || m.raw || m.bytes.empty()) return; HS & X = hs[i]; if (!X.armed) return; const uint8_t f = (uint8_t) m.bytes[0];
        if (f == view::F_MPING && X.ctl1 < 0 && E.vn[(size_t) i].p->observer().n_b2_ctl > 0) X.ctl1 = E.ts();
        if (f == view::F_SAMPLE && X.draw1 < 0) X.draw1 = E.ts(); };
    E.at(110.0, [&] { for (int h : W.w.heads) hs[h].ans110 = E.vn[(size_t) h].p->observer().n_answered(); });
    E.run_until(60 + mins * 60 + 1);
    int ok = 0, moment = 0, within = 0, ans3 = 0, b2_one = 0; std::vector<double> delay, spread; std::string rd;
    for (int h : W.w.heads) { HS & X = hs[h]; const view::Observer & ob = E.vn[(size_t) h].p->observer(); double lo = 1e18, hi = -1e18; bool all = X.left.size() == 3;
        for (auto & kv : X.left) { if (kv.second < 0) all = false; lo = std::min(lo, kv.second); hi = std::max(hi, kv.second); }
        for (auto & k : X.at60) { auto it = X.top.find(k); if (!k.empty() && it != X.top.end()) X.word = std::max(X.word, it->second); }
        const bool m1 = all && hi - lo < 1e-9, w1 = all && X.word >= 0 && hi - X.word <= 26.0, a1 = X.ans110 == 3, b1 = ob.n_b2 == 1;
        moment += m1; within += w1; ans3 += a1; b2_one += b1; ok += m1 && w1 && a1 && b1; if (all) { delay.push_back(hi - X.word); spread.push_back(hi - lo); }
        std::string lv; for (auto & kv : X.left) lv += fmt("%s%.1f", lv.empty() ? "" : ", ", kv.second);
        std::string hw; for (auto & s : X.how) hw += std::string(hw.empty() ? "" : ", ") + "\"" + s + "\"";
        rd += fmt("%s{\"head\": %d, \"word\": %.1f, \"leaves\": [%s], \"by\": [%s], \"b2\": %llu, \"b2_t\": %.1f, \"ctl1\": %.1f, \"draw1\": %.1f, \"heard1\": %.1f, \"silent\": %llu, \"ctl\": %llu, \"ans110\": %d}", rd.empty() ? "" : ", ",
            h, X.word, lv.c_str(), hw.c_str(), (unsigned long long) ob.n_b2, ob.n_b2 > 0 ? ob.last_b2() : -1.0, X.ctl1, X.draw1, X.heard1, (unsigned long long) ob.n_silent, (unsigned long long) ob.n_b2_ctl, X.ans110); }
    Res r; r.rule = "RB2 (5c.19 B2): D-04's world, every head's three sources crash at 60 s: every head empties its three slots at one moment within 26 s of their last word, has three answering at 110 s, and makes one B2 over the run";
    r.pass = ok == (int) W.w.heads.size();
    r.measures = fmt("{\"heads\": %zu, \"heads_pass\": %d, \"one_moment\": %d, \"within_26s\": %d, \"three_answering_110\": %d, \"one_b2\": %d, \"last_leave_after_word_s\": %s, \"leave_spread_s\": %s, \"sources_at_60_not_those_of_12\": %d, \"heads_read\": [%s]}",
        W.w.heads.size(), ok, moment, within, ans3, b2_one, rb_list(delay).c_str(), rb_list(spread).c_str(), differ12, rd.c_str());
    return done(E, r);
}

// RB3 (B2's guard; directory-spec 5c.19 as round 922 amended it): from 60 s each head's own line down (Dev::down_until, the
// emulator's NAMED TEST SWITCH: its device runs on, every datagram to or from it lost) for --rb3-blips' lengths in turn (8, 9 and
// 20 s). Pass: no B2 at any head (DIR-I110); every head whose blip is under 10 s has at 120 s the three sources it had at 59 s.
// A head's blip of 10 s or more: its sources read only (5c's own 30-s rule may replace a slot)
static Res c_rb3(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 4;
    std::vector<double> bl; { size_t a = 0; const std::string & s = o.rb3_blips; while (a <= s.size()) { size_t b = s.find(',', a); if (b == std::string::npos) b = s.size(); if (b > a) bl.push_back(atof(s.substr(a, b - a).c_str())); a = b + 1; } }
    if (bl.empty()) bl.push_back(8);
    RbW W = rb_world(E, S, H); const int NH = (int) W.w.heads.size(); std::vector<std::vector<std::string>> at59((size_t) NH), at120((size_t) NH);
    E.at(59.0, [&] { for (int j = 0; j < NH; j++) at59[(size_t) j] = E.vn[(size_t) W.w.heads[(size_t) j]].p->sources(); });
    E.at(60.0, [&] { for (int j = 0; j < NH; j++) E.dev[(size_t) E.vn[(size_t) W.w.heads[(size_t) j]].dev].down_until = E.now + (int64_t) (bl[(size_t) j % bl.size()] * 1e6); });
    E.at(120.0, [&] { for (int j = 0; j < NH; j++) at120[(size_t) j] = E.vn[(size_t) W.w.heads[(size_t) j]].p->sources(); });
    E.run_until(60 + mins * 60 + 1);
    uint64_t b2 = 0; int judged = 0, kept = 0; std::string by;
    for (size_t q = 0; q < bl.size(); q++) { int n = 0, ch = 0; uint64_t qb2 = 0, sil = 0, ctl = 0;
        for (int j = (int) q; j < NH; j += (int) bl.size()) { const view::Observer & ob = E.vn[(size_t) W.w.heads[(size_t) j]].p->observer(); n++; qb2 += ob.n_b2; sil += ob.n_silent; ctl += ob.n_b2_ctl;
            const bool same = at59[(size_t) j] == at120[(size_t) j]; ch += !same; if (bl[q] < 10.0) { judged++; kept += same; } }
        b2 += qb2; by += fmt("%s\"%g\": {\"heads\": %d, \"b2\": %llu, \"changed_by_120\": %d, \"silent_30s\": %llu, \"b2_ctl\": %llu}", by.empty() ? "" : ", ", bl[q], n, (unsigned long long) qb2, ch, (unsigned long long) sil, (unsigned long long) ctl); }
    Res r; r.rule = "RB3 (5c.19 B2's guard, as amended by round 922): D-04's world, each head's own line down from 60 s for " + o.rb3_blips + " s in turn: no B2 at any head (DIR-I110); every head whose blip is under 10 s has at 120 s its sources of 59 s (a longer blip's: read only)";
    r.pass = b2 == 0 && kept == judged;
    r.measures = fmt("{\"blips\": \"%s\", \"b2\": %llu, \"judged_heads\": %d, \"judged_kept\": %d, \"by_blip\": {%s}, \"line_down_lost\": %llu}", o.rb3_blips.c_str(), (unsigned long long) b2, judged, kept, by.c_str(), (unsigned long long) E.n_down);
    return done(E, r);
}

// RB4 (B3): at 50 s 20% of the members leave with a goodbye and 10% crash; at 60 s every head's three sources crash. Pass: DIR-I111
// at every take after 13 s, an oracle of the head's table and marks at the take (Observer::test_took, before it is made): with
// rb3, the candidates B3 kept are those the oracle finds neither held SUSPECT, DEAD or LEFT nor marked (the slot's own source
// kept), a key the oracle would pass over is taken only when B3 kept none that 5c would take, and then 5c's choice; with rb3 off
// (the control) a take of a key held SUSPECT, DEAD or LEFT counts against it (an upper bound: its candidates not read).
// Reported: the takes of a device offline at the take, against the control's
static Res c_rb4(const Opt & o) {
    Emu E(o, o.seed); const int S = def(o.nodes, 200), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 4;
    RbW W = rb_world(E, S, H);
    std::vector<int> lv, cr; for (int i : W.w.members) { const double u = E.rng.u(); if (u < 0.2) lv.push_back(i); else if (u < 0.3) cr.push_back(i); }
    E.at(50.0, [&E, &lv, &cr] { for (int i : lv) E.go_off(E.vn[(size_t) i].dev, true); for (int i : cr) E.go_off(E.vn[(size_t) i].dev, false); });
    E.at(60.0, [&E, &W] { for (auto & src : W.src) for (int s : src) E.go_off(E.vn[(size_t) s].dev, false); });
    uint64_t takes = 0, off = 0, gone_t = 0, marked = 0, fell = 0, bad = 0, disagree = 0, untracked = 0; std::string first_bad; const bool rb3 = o.vw.rb3;
    for (int h : W.w.heads) E.vn[(size_t) h].p->observer().test_took = [&, h](double t, int, const std::string & k) {
        if (t < 13.0) return;   // (the sources given at 12 s: a test switch, D-04's)
        takes++; DirNode & D = *E.vn[(size_t) h].p; view::Observer & ob = D.observer();
        auto gone = [&](const std::string & c) { const int st = D.swarm().state_of(c); return st == swarm::M_SUSPECT || st == swarm::M_DEAD || st == swarm::M_LEFT; };
        auto skip = [&](const std::string & c) { return gone(c) || ob.unanswered(t, c); };
        if (!rb_online(E, k)) off++; if (gone(k)) gone_t++; if (ob.unanswered(t, k)) marked++;
        if (!rb3) { if (gone(k)) { bad++; if (first_bad.empty()) first_bad = fmt("t=%.1f head=%d: held gone", t, h); } return; }
        const view::Observer::B3Read & r = ob.b3_last;
        if (r.t != t || r.best != k) { untracked++; return; }
        std::vector<std::string> f; for (auto & c : r.cands) if ((!r.own.empty() && c == r.own) || !skip(c)) f.push_back(c);
        if (f != r.kept) { disagree++; if (first_bad.empty()) first_bad = fmt("t=%.1f head=%d: kept %zu, the oracle %zu", t, h, r.kept.size(), f.size()); }
        if (r.fell) { fell++; if (k != r.plain) bad++; }
        else if (skip(k) && k != r.own) { bad++; if (first_bad.empty()) first_bad = fmt("t=%.1f head=%d: passed-over key taken", t, h); } };
    E.run_until(60 + mins * 60 + 1);
    Res r; r.rule = rb3 ? "RB4 (5c.19 B3): D-04's world, 20% leave and 10% crash at 50 s, every head's sources crash at 60 s: DIR-I111 at every take (an oracle of the head's table and marks at the take)"
                        : "RB4's control (rb3 off): no take of a key the head holds SUSPECT, DEAD or LEFT (an upper bound of DIR-I111's breaks: the candidates not read)";
    r.pass = takes > 0 && bad == 0 && disagree == 0 && untracked == 0;
    r.measures = fmt("{\"left\": %zu, \"crashed\": %zu, \"takes\": %llu, \"takes_offline\": %llu, \"takes_held_gone\": %llu, \"takes_marked\": %llu, \"b3_fell\": %llu, \"bad\": %llu, \"disagree\": %llu, \"untracked\": %llu, \"first_bad\": \"%s\"}",
        lv.size(), cr.size(), (unsigned long long) takes, (unsigned long long) off, (unsigned long long) gone_t, (unsigned long long) marked, (unsigned long long) fell, (unsigned long long) bad, (unsigned long long) disagree, (unsigned long long) untracked, first_bad.c_str());
    for (int h : W.w.heads) E.vn[(size_t) h].p->observer().test_took = nullptr;
    return done(E, r);
}

// RB5 (B3 among liars): HV1's world (600 members, 50 heads with 8 contacts, 60 minutes) with 20% liar-suspect members in place of
// hide. Pass: HV1's rule (every head's best 16 hold >= 8 honest members in >= 99% of head-minutes, from 300 s). Reported: the
// liars' share of the heads' slots, read each minute from 60 s, against the control's
static Res c_rb5(const Opt & o) {
    Emu E(o, o.seed); HostileSw hs = parse_hostile(o.hostile.empty() ? "liar-suspect:0.2" : o.hostile);
    const int S = def(o.nodes, 600), H = def(o.heads, 50); const double mins = o.minutes > 0 ? o.minutes : 60;
    World w = make_swarm(E, 0, S, 0, H, hs, -1, 1800, 8);
    int checks = 0, right = 0, worst = 99; uint64_t slots = 0, liar_slots = 0;
    for (double t = 300; t <= mins * 60; t += 60) E.at(t, [&E, &w, &checks, &right, &worst] { for (int h : w.heads) { checks++; const int n = honest_in(E, E.vn[(size_t) h].p->head_view(), 16); worst = std::min(worst, n); right += n >= 8; } });
    for (double t = 60; t <= mins * 60; t += 60) E.at(t, [&E, &w, &slots, &liar_slots] { for (int h : w.heads) for (auto & k : E.vn[(size_t) h].p->sources()) { if (k.empty()) continue; slots++; if (E.hostile_keys.count(k)) liar_slots++; } });
    E.run_until(mins * 60 + 1);
    Res r; r.rule = "RB5 (5c.19 B3 among liars): HV1's world with 20% liar-suspect: every head's best 16 hold >= 8 honest members in >= 99% of head-minutes (from 300 s)";
    r.pass = checks > 0 && right * 100 >= 99 * checks;
    r.measures = fmt("{\"hostile\": \"%s\", \"checks\": %d, \"right\": %d, \"fewest_honest_of_16\": %d, \"slot_reads\": %llu, \"liar_slots\": %llu, \"liar_share\": %.4f}", o.hostile.empty() ? "liar-suspect:0.2" : o.hostile.c_str(), checks, right, worst,
        (unsigned long long) slots, (unsigned long long) liar_slots, slots ? (double) liar_slots / (double) slots : 0.0);
    return done(E, r);
}

// ---------------------------------------------------------------- main
static bool parse_range(const std::string & s, double & lo, double & hi) { const size_t d = s.find('-'); if (d == std::string::npos) return false; lo = atof(s.substr(0, d).c_str()); hi = atof(s.substr(d + 1).c_str()); return hi >= lo && lo >= 0; }
// ---------------------------------------------------------------- v50k (round 986c; directory-spec 5c.23 as built): HN1 to HN4, WRITTEN, NOT RUN.
// Each turns ViewConf's two_halves on in its own world (whatever --two-halves says). HN1: a walk (4 answerers, 2 rounds, B from
// measured keys only); HN2: every member answering NEARQ with 16 colluders of one network: at most 2 of it in any view (DIR-I30
// over A and B); HN3: a watched key's goodbye: its card gone at the head within 2 s; HN4: a third NEARQ in a second answered n 0
static Res c_hn1(const Opt & o) {
    Opt q = o; q.vw.two_halves = true; Emu E(q, q.seed); HostileSw none;
    const int S = def(o.nodes, 300), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 20;
    World w = make_swarm(E, 0, S, 0, H, none, -1, 1800, 8);
    int walked = 0, with_b = 0, b_unmeasured = 0, b_over = 0, lists = 0; uint64_t nearq = 0, named = 0, rounds2 = 0;
    E.at(mins * 60, [&] {
        for (int h : w.heads) { auto & ob = E.vn[(size_t) h].p->observer(); if (ob.n_walks > 0 && ob.n_nh_q >= 4) walked++; nearq += ob.n_nh_q; named += ob.n_nh_named; rounds2 += ob.n_nh_q >= 8;
            const auto b = ob.b_keys(32); if (!b.empty()) with_b++; if (b.size() > 16) b_over++;
            for (auto & k : b) { const double r = ob.rtt(k); if (r < 0 || r >= 1e8) b_unmeasured++; } }
        for (int m : w.members) if (!E.vn[(size_t) m].p->near_list().list(E.ts()).empty()) lists++; });
    E.run_until(mins * 60 + 1);
    Res r; r.rule = "HN1 (5c.23): 300 members, 10 heads, two halves on, 20 min: every head walked (4 NEARQs or more), 90% of heads hold a B, no key of B unmeasured by its head, B never over 16 of 32 (DIR-I146)";
    r.pass = walked == H && with_b * 10 >= 9 * H && b_unmeasured == 0 && b_over == 0;
    r.measures = fmt("{\"heads\": %d, \"walked\": %d, \"with_b\": %d, \"b_unmeasured\": %d, \"b_over_half\": %d, \"heads_with_two_rounds\": %llu, \"nearq\": %llu, \"named\": %llu, \"members_with_a_list\": %d}", H, walked, with_b, b_unmeasured, b_over, (unsigned long long) rounds2, (unsigned long long) nearq, (unsigned long long) named, lists);
    return done(E, r);
}
static Res c_hn2(const Opt & o) {
    Opt q = o; q.vw.two_halves = true; Emu E(q, q.seed); HostileSw none;
    const int S = def(o.nodes, 300), H = def(o.heads, 10); const double mins = o.minutes > 0 ? o.minutes : 20;
    World w = make_swarm(E, 0, S, 0, H, none, -1, 1800, 8);
    std::vector<int> col; std::vector<std::string> ck;
    for (int k = 0; k < 16; k++) { const int d = E.add_dev(OPEN); E.dev[(size_t) d].asn = 777; NodeConf c; c.block = 0; c.reachable = true; const int i = E.add_node(d, c); col.push_back(i); ck.push_back(E.vn[(size_t) i].key); }
    for (int f : col) { for (int k = 0; k < 8; k++) E.vn[(size_t) f].p->contact(E.vn[(size_t) w.members[(size_t) E.rng.below(w.members.size())]].key); E.at(E.rng.range(0, 10), [&E, f] { E.publish(f); }); }
    for (int m : w.members) E.vn[(size_t) m].p->near_list().lie = ck;   // every member's NEARA names the 16 colluders (a named test switch: the worst answerer everywhere)
    for (int f : col) E.vn[(size_t) f].p->near_list().lie = ck;
    int checks = 0, worst = 0, in_b = 0;
    for (double t = 300; t <= mins * 60; t += 60) E.at(t, [&] { for (int h : w.heads) { checks++; int n = 0; for (auto & k : E.vn[(size_t) h].p->head_view()) { auto it = E.by_key.find(k); if (it != E.by_key.end() && E.dev[(size_t) E.vn[(size_t) it->second].dev].asn == 777) n++; }
        worst = std::max(worst, n); for (auto & k : E.vn[(size_t) h].p->observer().b_keys(32)) if (std::find(ck.begin(), ck.end(), k) != ck.end()) in_b++; } });
    E.run_until(mins * 60 + 1);
    Res r; r.rule = "HN2 (5c.23): every member names 16 colluders of one network in its NEARA: no head's view holds more than 2 of that network at any minute from 300 s (DIR-I30 over A and B; DIR-I146)";
    r.pass = checks > 0 && worst <= 2;
    r.measures = fmt("{\"checks\": %d, \"most_of_the_network_in_a_view\": %d, \"colluder_places_in_b\": %d}", checks, worst, in_b);
    return done(E, r);
}
static Res c_hn3(const Opt & o) {
    Opt q = o; q.vw.two_halves = true; Emu E(q, q.seed); HostileSw none;
    const int S = def(o.nodes, 300), H = def(o.heads, 10);
    World w = make_swarm(E, 0, S, 0, H, none, -1, 1800, 8);
    std::map<std::pair<int, std::string>, double> gone, left; std::set<int> used;
    E.on_ev = [&](int i, const DirEvent & e) { if ((e.kind == EV_CARD_GONE || e.kind == EV_LAPSED) && E.vn[(size_t) i].head) { auto k = std::make_pair(i, e.key); if (!gone.count(k)) gone[k] = e.t; } };
    for (size_t x = 0; x < w.heads.size(); x++) { const int h = w.heads[x];
        E.at(900.0 + 6.0 * (double) x, [&E, &left, &used, h] { auto & ob = E.vn[(size_t) h].p->observer(); const auto P = ob.ranked();
            for (auto & k : ob.b_keys(32)) { if (std::find(P.begin(), P.end(), k) != P.end()) continue; auto it = E.by_key.find(k); if (it == E.by_key.end() || used.count(E.vn[(size_t) it->second].dev)) continue;
                used.insert(E.vn[(size_t) it->second].dev); left[{ h, k }] = E.ts(); E.go_off(E.vn[(size_t) it->second].dev, true); return; } }); }
    E.run_until(900.0 + 6.0 * (double) w.heads.size() + 30.0);
    int cases = 0, ok = 0; double worst = 0;
    for (auto & l : left) { cases++; auto g = gone.find(l.first); const double d = g == gone.end() ? 1e9 : g->second - l.second; worst = std::max(worst, d); ok += d <= 2.0; }
    Res r; r.rule = "HN3 (5c.23 (5), DIR-I148): a key of a head's B that no TOP of it lists says goodbye: its card gone at that head within 2 s, every case";
    r.pass = cases > 0 && ok == cases;
    r.measures = fmt("{\"cases\": %d, \"within_2_s\": %d, \"slowest_s\": %.3f}", cases, ok, worst > 1e8 ? -1.0 : worst);
    return done(E, r);
}
static Res c_hn4(const Opt & o) {
    Opt q = o; q.vw.two_halves = true; Emu E(q, q.seed); HostileSw none;
    const int S = def(o.nodes, 100), H = def(o.heads, 3);
    World w = make_swarm(E, 0, S, 0, H, none);
    std::map<std::string, std::vector<int>> got;   // a head's key -> the n of each NEARA it was sent
    E.on_out = [&](int, const DirOut & m) { if (m.raw || m.bytes.size() < 10 || (uint8_t) m.bytes[0] != view::F_NEARA) return; got[m.to_key].push_back((uint8_t) m.bytes[9]); };
    int trials = 0, ok = 0;
    for (int x = 0; x < 10 && x < (int) w.members.size(); x++) { const int m = w.members[(size_t) x];
        E.at(300.0 + 2.0 * x, [&E, &w, &got, &trials, &ok, m] { if (w.heads.size() < 3) return; trials++; got.clear();
            for (int j = 0; j < 3; j++) { const int h = w.heads[(size_t) j]; E.vn[(size_t) m].p->on_message({ E.ts() + 0.05 * j, E.vn[(size_t) h].key, E.vn[(size_t) m].p->frame_hdr(view::F_NEARQ) + std::string(1, (char) 16) }); E.drain(m); }
            const auto & a = got[E.vn[(size_t) w.heads[0]].key]; const auto & b = got[E.vn[(size_t) w.heads[1]].key]; const auto & c = got[E.vn[(size_t) w.heads[2]].key];
            if (a.size() == 1 && b.size() == 1 && c.size() == 1 && c[0] == 0) ok++; }); }
    E.run_until(330.0);
    Res r; r.rule = "HN4 (5c.23 (2), rule (6)): three NEARQs to one member within a second: three NEARAs, the third n 0 (busy), at each of 10 members";
    r.pass = trials == 10 && ok == trials;
    r.measures = fmt("{\"trials\": %d, \"right\": %d}", trials, ok);
    return done(E, r);
}

int main(int argc, char ** argv) {
    Opt o; auto need = [&](int & i) -> std::string { if (i + 1 >= argc) { fprintf(stderr, "dir-emu: %s needs a value\n", argv[i]); exit(2); } return argv[++i]; };
    for (int i = 1; i < argc; i++) {
        const std::string a = argv[i];
        if (a == "--case") o.kase = need(i); else if (a == "--seed") o.seed = strtoull(need(i).c_str(), nullptr, 10); else if (a == "--nodes") o.nodes = atoi(need(i).c_str());
        else if (a == "--heads") o.heads = atoi(need(i).c_str()); else if (a == "--minutes") o.minutes = atof(need(i).c_str()); else if (a == "--loss") o.loss = atof(need(i).c_str());
        else if (a == "--delay-ms") { const std::string v = need(i); const size_t c = v.find(','); if (!parse_range(v.substr(0, c), o.d_lo, o.d_hi) || (c != std::string::npos && !parse_range(v.substr(c + 1), o.a_lo, o.a_hi))) { fprintf(stderr, "dir-emu: --delay-ms LO-HI[,LO-HI]\n"); return 2; } }
        else if (a == "--classes") { const std::string v = need(i); if (sscanf(v.c_str(), "%lf,%lf,%lf", &o.c_open, &o.c_cone, &o.c_strict) != 3 || o.c_open + o.c_cone + o.c_strict <= 0) { fprintf(stderr, "dir-emu: --classes OPEN,CONE,STRICT (shares)\n"); return 2; } }
        else if (a == "--regions") o.regions = std::max(1, atoi(need(i).c_str())); else if (a == "--hostile") o.hostile = need(i); else if (a == "--partition") o.partition = need(i);
        else if (a == "--asn") o.asn = std::max(1, atoi(need(i).c_str())); else if (a == "--dht-nodes") o.dht_nodes = atoi(need(i).c_str()); else if (a == "--dht-hostile") o.dht_hostile = need(i);
        else if (a == "--keep-s") o.keep_s = atof(need(i).c_str()); else if (a == "--n-dir") o.n_dir = atoi(need(i).c_str()); else if (a == "--trials") o.trials = atoi(need(i).c_str());
        else if (a == "--json") o.json = need(i); else if (a == "--max-inflight") o.max_inflight = (size_t) atoll(need(i).c_str()); else if (a == "--max-cards") o.max_cards = atof(need(i).c_str());
        else if (a == "--dht-paths") o.dht_paths = std::max(1, atoi(need(i).c_str())); else if (a == "--no-density") o.no_density = true;   // v2 (03.5): mt-node's DHT client
        else if (a == "--tick-ms") o.tick_s = std::max(1.0, atof(need(i).c_str())) / 1000.0; else if (a == "--slow") o.slow = atof(need(i).c_str());   // v3 (03.6)
        else if (a == "--period-ms") o.sw.period_s = atof(need(i).c_str()) / 1000.0; else if (a == "--probe-timeout-ms") o.sw.probe_timeout_s = atof(need(i).c_str()) / 1000.0;
        else if (a == "--suspicion-max-s") o.sw.susp_max_s = atof(need(i).c_str()); else if (a == "--fanout") o.sw.active = std::max(1, atoi(need(i).c_str())); else if (a == "--passive") o.sw.passive = std::max(1, atoi(need(i).c_str()));
        else if (a == "--shuffle-s") o.sw.shuffle_s = atof(need(i).c_str()); else if (a == "--selfcheck-s") o.sw.selfcheck_s = atof(need(i).c_str());
        else if (a == "--spread") { const std::string v = need(i); if (v != "lazy" && v != "plumtree") { fprintf(stderr, "dir-emu: --spread lazy|plumtree\n"); return 2; } o.sp.plumtree = v == "plumtree"; }   // v4 (03.7)
        else if (a == "--batch-ms") o.sp.batch_s = atof(need(i).c_str()) / 1000.0; else if (a == "--graft-ms") o.sp.graft_wait_s = atof(need(i).c_str()) / 1000.0; else if (a == "--sync-s") o.sp.sync_s = atof(need(i).c_str());
        else if (a == "--crash-log") o.crash_log = need(i);   // v25 (round 366): SP3c's line a crash and its summary, appended
        else if (a == "--own-ask-s") o.sw.own_ask_s = atof(need(i).c_str());   // v19 (directory-spec 5a.12): the asks' cycle; 0 off (a diagnosis switch)
        else if (a == "--probe-tries") o.sw.probe_tries = std::max(1, atoi(need(i).c_str())); else if (a == "--dead-floor-s") o.sw.dead_floor_s = atof(need(i).c_str()); else if (a == "--short-one-s") o.sw.short_one_s = atof(need(i).c_str());   // v50 (round 944, 5a.27)   // v26 (5a.16 (3), (4)): SwarmConf's, as every timer
        else if (a == "--two-halves") o.vw.two_halves = atoi(need(i).c_str()) != 0;   // v50k (round 986c, directory-spec 5c.23): 1 the head's view in two halves for every node (0, the default: off, v50j's world)
        else if (a == "--pace") o.vw.pace = atoi(need(i).c_str()) != 0;   // v30 (round 526, 5c.12): 0 the old rule (a measure)
        else if (a == "--void-k") o.sw.void_k = std::max(0, atoi(need(i).c_str()));
        else if (a == "--key-trace") { o.key_trace = atoi(need(i).c_str()); o.key_trace_out = need(i); }   // v44b (round 728): a NAMED TEST READ, one node traced (P44, D-06)
        else if (a == "--apart-whole") o.apart_whole = atoi(need(i).c_str()) != 0;   // v48e (round 826, 5c.14 (4c)): 0 v48d's world
        else if (a == "--dir-selftest") { std::string why; bool ok = kept_alive_selftest(why); printf("%s\n", ok ? "KA ok (5c.14 (4), (4b) and round 826's (4c): (A)-(D))" : ("KA WRONG: " + why).c_str());
            if (ok) { ok = view::unheard_selftest(why); printf("%s\n", ok ? "UH ok (5c.15: (A)-(G), round 827's (1b) its (G))" : ("UH WRONG: " + why).c_str()); }
            if (ok) { ok = view::kept_rank_selftest(why); printf("%s\n", ok ? "RK ok (5c.18, DIR-I108: (A)-(D))" : ("RK WRONG: " + why).c_str()); }
            if (ok) { ok = view::recover_selftest(why) && view::rb4_selftest(why); printf("%s\n", ok ? "RB ok (5c.19: (A)-(O))" : ("RB WRONG: " + why).c_str()); }   // (round 977: B4's (K)-(O), rb4_selftest)   // round 977 (round 922's RB, in the tree)
                                   if (ok) { ok = swarm::short_one_selftest(why); printf("%s\n", ok ? "SH ok (5a.27, DIR-I112: (A)-(H))" : ("SH WRONG: " + why).c_str()); }
                                   if (ok) { ok = dirlook::selftest(why); printf("%s\n", ok ? "LK ok (10.17.5, DIR-I153: the looks' table: two looks, four cores, 600 s after the last asking, an ended look frees only its own cores)" : ("LK WRONG: " + why).c_str()); }   /* v50i (round 983) */
                                   if (ok) { ok = dir::kcount_selftest(why); printf("%s\n", ok ? "KC ok (3b.13e (B), WK-I30: off by default, a counting core sends what its twin sends, an answer asked for told from a push at the answerer and at the asker)" : ("KC WRONG: " + why).c_str()); }   /* v50i (round 983) */
                                   if (ok) { ok = view::hn_selftest(why); printf("%s\n", ok ? "HN ok (5c.23 as built: (A) off, RB (J)'s record RBJ_V49A; (B) a member's near list and its NEARA; (C) the walk, B, a liar's network capped; (D) strikes; (E) WATCH at both ends; (F) MPONG busy; (G) the kept view)" : ("HN WRONG: " + why).c_str()); }   /* v50k (round 986c) */
                                   if (ok) { ok = quiet_emu_selftest(why); printf("%s\n", ok ? "QM ok (13.8 and 11.2's --quiet-share: mt-swarm.h's quiet figures; a quiet node as mt-node's --dir-quiet; the draw: none at 0, all at 100, 30 percent of 10,000 devices within 2,700 to 3,300 at three seeds, a device quiet at 10 quiet at 30)" : ("QM WRONG: " + why).c_str()); }   /* v50f (round 974) */ return ok ? 0 : 1; }   // v50 (round 944)   // v48e (round 826); v48f (round 827): UH after KA; v49a (round 907): RK
        else if (a == "--dht-log") o.dht_log = need(i);   // v48g (round 877): a NAMED TEST READ, every DHT request, its answer, each raw datagram's fate (D-06, P44)
        else if (a == "--cache-log") o.cache_log = need(i);   // v48g (round 877): a NAMED TEST READ, each member's return: its contacts, its host's cache, its first neighbour (D-06, P44)
        else if (a == "--rank-read") o.rank_read = atoi(need(i).c_str());   // v49a (round 907)
        else if (a == "--recover") o.recover = atoi(need(i).c_str());   // v49a+922 (round 922, directory-spec 5c.19): 1 turns B1, B2 and B3 on (0, the default: v49a+921's world)
        else if (a == "--recover-parts") o.recover_parts = need(i);   // v49a+922: a diagnosis, only the parts named (1, 2, 3; e.g. 1,3)
        else if (a == "--rb4") o.vw.rb4 = atoi(need(i).c_str()) != 0;   // round 977 (directory-spec 5c.19's B4, DIR-I113; open item G.52): 1 turns B4 on for every head (0, the default: off)
        else if (a == "--rb-hear-run") o.rb_hear_run = atoi(need(i).c_str());   // v49a+922: 0, a NAMED TEST SWITCH (B2 on anything heard in the last 12 s; RB3's and the selftest's (E) failing arm)
        else if (a == "--rb3-blips") o.rb3_blips = need(i);   // v49a+922: RB3's blips in s, the heads in turn (8,9,20 the default)
        else if (a == "--uh-log") o.uh_log = need(i);   // v48d (round 823): a NAMED TEST READ, 5c.15's keys out of a head's P and back (D-06, P44)
        else if (a == "--head-trace") o.head_trace = need(i);   // v48d (round 823): a NAMED TEST READ, the head's side of each wrong member at a check (D-06, P44); v50b (round 944c): D-03's late heads
        else if (a == "--top-trace") o.top_trace = need(i);   // v48d (round 823): a NAMED TEST READ, each source's TOP rebuilt for each absent member (D-06, P44)
        else if (a == "--absent-log") o.absent_log = need(i);   // v46c (round 809): a NAMED TEST READ, P44's members demanded and absent, a line each
        else if (a == "--gone-log") o.gone_log = need(i);   // v43b (round 726): a NAMED TEST READ, P44's and D-06's members ranked while gone 5 s, a line each
        else if (a == "--sw-trace") o.sw_trace = need(i);   // v42b (round 724): a NAMED TEST READ, SW1's and SW2's false-DEAD episodes of 20 s or more traced
        else if (a == "--top-alive") o.vw.top_alive = o.sw.alive_unknown = atoi(need(i).c_str()) != 0;   // v42 (5c.14): ViewConf's top_alive and SwarmConf's alive_unknown (0: v41's rules)
        else if (a == "--stry-gap-s") o.sw.stry_gap_s = std::max(0.0, atof(need(i).c_str()));   // v45 (5a.24 (1)): SwarmConf's stry_gap_s (0: v44's shared cap)
        else if (a == "--uh-late") o.vw.uh_late = atoi(need(i).c_str()) != 0;   // v48f (round 827, 5c.15 (1b)): 0 v48e's world (acts only with --unheard 1)
        else if (a == "--unheard") o.vw.unheard = atoi(need(i).c_str()) != 0;   // v48 (5c.15, DIR-I104): ViewConf's unheard (0: v47's rule, the default since v48c, decision 266)
        else if (a == "--lone-extra") o.sw.lone_extra = atoi(need(i).c_str()) != 0;   // v47 (5a.25 (2)): SwarmConf's lone_extra (0: v46c's lone fan, the contacts only)
        else if (a == "--bye-heard") o.sw.bye_heard = atoi(need(i).c_str()) != 0;   // v47 (5a.25 (3)): SwarmConf's bye_heard (0: v46c's goodbye)
        else if (a == "--stry-at-dead") o.sw.stry_at_dead = atoi(need(i).c_str()) != 0;   // v45 (5a.24 (2)): SwarmConf's stry_at_dead (0: v44's rule)
        else if (a == "--susp-try-s") o.sw.susp_try_s = std::max(0.0, atof(need(i).c_str()));   // v41 (5a.23): SwarmConf's susp_try_s (0: v40's rules)
        else if (a == "--retry-keep-s") o.sw.retry_keep_s = std::max(0.0, atof(need(i).c_str()));   // v39 (5a.22): SwarmConf's retry_keep_s (0: v38's rules)   // v38 (5a.21): SwarmConf's void_k (0: v37's rules)
        else if (a == "--answer-cap-s") o.sw.answer_cap_s = std::max(0.0, atof(need(i).c_str())); else if (a == "--ping-gap") o.sw.ping_gap = std::max(0.0, atof(need(i).c_str()));   // v27 (5a.17; open item 34 (l)): SwarmConf's
        else if (a == "--quiet-share") { o.quiet_share = atof(need(i).c_str()); if (!(o.quiet_share >= 0 && o.quiet_share <= 100)) { fprintf(stderr, "dir-emu: --quiet-share P, a percent in [0, 100]\n"); return 2; } }   // v50f (round 974; directory-spec 13.8, 11.2): 0, the default: no quiet member, v50e's world
        else if (a == "--version") { printf("%s\n", EMU_VERSION); return 0; }
        else { fprintf(stderr, "dir-emu: unknown option %s\n", a.c_str()); return 2; }
    }
    if (o.loss < 0 || o.loss >= 1) { fprintf(stderr, "dir-emu: --loss is a share in [0, 1)\n"); return 2; }
    if (o.recover || !o.recover_parts.empty()) { const bool all = o.recover_parts.empty();   // v49a+922 (round 922): ViewConf's rb1-rb3 (5c.19)
        o.vw.rb1 = all || o.recover_parts.find('1') != std::string::npos; o.vw.rb2 = all || o.recover_parts.find('2') != std::string::npos; o.vw.rb3 = all || o.recover_parts.find('3') != std::string::npos; }
    o.vw.hear_run = o.rb_hear_run != 0;
    if (!o.partition.empty()) fprintf(stderr, "dir-emu: --partition is taken by P44's own groups in this version (G:T0:T1 for the cases that read it: none yet)\n");
    const char * names[] = { "DE0", "D-01", "D-02", "D-03", "D-04", "D-05", "D-06", "D-07", "D-07n", "P44", "I2", "I3", "I3b", "I3f", "I5", "WH1", "SW1", "SW2", "SW4", "SW5", "SW6", "SW7", "SP1", "SP2", "SP3", "SP3c", "SP4", "SP5", "SP6", "KC1", "HV1", "HV2", "HV3", "HV4", "HV5", "TW1", "AV1", "AV2", "AV3", "AV3b", "AV4", "RL1", "JG1", "BK1", "HV6", "UN4", "UN5", "OB1", "RB1", "RB2", "RB3", "RB4", "RB5", "HF1", "HF2", "HF3", "HF4", "HF5", "HF6", "HN1", "HN2", "HN3", "HN4" };   /* v50k (round 986c): HN1 to HN4 */   /* v50i (round 983): HF1 to HF6 */
    std::vector<std::string> run; if (o.kase == "all") for (auto n : names) run.push_back(n); else run.push_back(o.kase);
    int rc = 0;
    for (auto & k : run) {
        const auto t0 = std::chrono::steady_clock::now(); Res r;
        if (k == "DE0") r = c_de0(o); else if (k == "D-01") r = c_d01(o); else if (k == "D-02") r = c_d02(o); else if (k == "D-03") r = c_d03(o);
        else if (k == "D-04") r = view_latest_case(o, false); else if (k == "D-05") r = view_latest_case(o, true); else if (k == "D-06") r = churn_case(o, false);
        else if (k == "D-07") r = join_case(o, false); else if (k == "D-07n") r = join_case(o, true); else if (k == "P44") r = churn_case(o, true);
        else if (k == "I2") r = c_i2(o); else if (k == "I3") r = c_i3(o, true); else if (k == "I3b") r = c_i3(o, false); else if (k == "WH1") r = c_wh1(o);
        else if (k == "SW1") r = c_sw_false(o, false); else if (k == "SW2") r = c_sw_false(o, true); else if (k == "SW4") r = c_sw4(o); else if (k == "SW5") r = c_sw5(o); else if (k == "SW6") r = c_sw6(o); else if (k == "SW7") r = c_sw7(o); else if (k == "I3f") r = c_i3f(o); else if (k == "I5") r = c_i5(o);
        else if (k == "SP1") r = c_sp_reach(o, false); else if (k == "SP3") r = c_sp_reach(o, true); else if (k == "SP3c") r = c_sp3c(o); else if (k == "SP2") r = c_sp2(o); else if (k == "SP4") r = c_sp4(o); else if (k == "KC1") r = c_kc1(o);   /* v44 (round 727, 3a.5b) */ else if (k == "SP5") r = c_sp5(o); else if (k == "SP6") r = c_sp6(o);
        else if (k == "HV1") r = c_hv12(o, true); else if (k == "HV2") r = c_hv12(o, false); else if (k == "HV3") r = c_hv3(o); else if (k == "HV4") r = c_hv4(o); else if (k == "HV5") r = c_hv5(o);
        else if (k == "TW1") r = c_tw1(o);
        else if (k == "OB1") r = c_ob1(o);   // v30 (round 526, 5c.12)
        else if (k == "RB1") r = c_rb1(o); else if (k == "RB2") r = c_rb2(o); else if (k == "RB3") r = c_rb3(o); else if (k == "RB4") r = c_rb4(o); else if (k == "RB5") r = c_rb5(o); else if (k == "HF1") r = c_hf1(o); else if (k == "HF2") r = c_hf2(o); else if (k == "HF3") r = c_hf3(o); else if (k == "HF4") r = c_hf4(o); else if (k == "HF5") r = c_hf5(o); else if (k == "HF6") r = c_hf6(o); else if (k == "HN1") r = c_hn1(o); else if (k == "HN2") r = c_hn2(o); else if (k == "HN3") r = c_hn3(o); else if (k == "HN4") r = c_hn4(o);   /* v50k (round 986c; 5c.23) */   /* v50i (round 983; 10.17.5) */   // v49a+922 (round 922, 5c.19)
        else if (k == "RL1") r = c_rl1(o);
        else if (k == "JG1") r = c_jg1(o);   // v9.5o (5a.2)
        else if (k == "BK1") r = c_bk1(o);   // v9.5o (5b.2)
        else if (k == "HV6") r = c_hv6(o);   // v9.5o (5c.2)
        else if (k == "UN4") r = c_un4(o); else if (k == "UN5") r = c_un5(o);   // v10 (09.2, directory-spec 14)
        else if (k == "AV1") r = c_av1(o); else if (k == "AV2") r = c_av2(o); else if (k == "AV3") r = c_av3(o, false); else if (k == "AV3b") r = c_av3(o, true); else if (k == "AV4") r = c_av4(o);
        else { fprintf(stderr, "dir-emu: unknown case %s\n", k.c_str()); return 2; }
        const double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::string rule; for (char ch : r.rule) { if (ch == '"' || ch == '\\') rule.push_back('\\'); rule.push_back(ch); }
        const std::string line = fmt("{\"case\": \"%s\", \"version\": \"%s\", \"seed\": %llu, \"hostile\": \"%s\", \"dht_hostile\": \"%s\", \"loss\": %g, \"pass\": %s, \"rule\": \"%s\", \"measures\": %s, \"trace\": \"%s\", \"events\": %llu, \"wait_dropped\": %llu, \"drops\": %s, \"records\": %s, \"swim\": %s, \"frame_bytes\": %s, \"memory_guard\": %s%s, \"wall_s\": %.1f}",
            k.c_str(), EMU_VERSION, (unsigned long long) o.seed, o.hostile.c_str(), o.dht_hostile.c_str(), o.loss, r.pass ? "true" : "false", rule.c_str(), r.measures.empty() ? "{}" : r.measures.c_str(),
            r.trace.c_str(), (unsigned long long) r.events, (unsigned long long) r.wait_dropped, r.drops.empty() ? "{}" : r.drops.c_str(), r.records.empty() ? "{}" : r.records.c_str(), r.swim.empty() ? "{}" : r.swim.c_str(), r.fbytes.empty() ? "{}" : r.fbytes.c_str(), r.guard ? "true" : "false", (r.quiet.empty() ? std::string() : ", \"quiet\": " + r.quiet).append((o.recover || !o.recover_parts.empty() || o.vw.rb4) && !r.recover.empty() ? ", \"recover\": " + r.recover : std::string()).c_str(), wall);   /* round 977 (5c.19): the recover object only with one of its switches on: without them the line is the one before */   // (v50f, round 974: the quiet object only with --quiet-share above 0: without it the line is v50e's but for the version's word)
        printf("%s\n", line.c_str()); fflush(stdout);
        if (!o.json.empty()) { FILE * f = fopen(o.json.c_str(), "ab"); if (f) { fprintf(f, "%s\n", line.c_str()); fclose(f); } }
        if (!r.pass) rc = 1;
    }
    return rc;
}
