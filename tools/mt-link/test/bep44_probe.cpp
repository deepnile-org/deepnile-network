// bep44_probe.cpp (round 388, 27 Nov 2026; open item B.52 (i) and (l)): BEP 44 on the real BitTorrent DHT, measured with
// mt-node's own DHT code and its friends' record. mt-node.cpp is included whole, its main renamed and nothing of it
// changed: the lookups, gets and puts are mt-node v9.6o's (dht_start_item, dht_step, dht_finish, dht_packet: the 8 closest
// that gave a token, BEP 42's first; the 25-s bound; BEP 43's "ro": we only ask), and the record is directory-spec 10.11's
// (fr_pair_of, fr_rec_keys, fr_rec_seal, fr_rec_open: 736 bytes, a random key and salt a pair and a day). This file only
// drives them and watches every answer before mt-node's own dht_packet takes it.
// Only outgoing UDP to the DHT's nodes over IPv4 (no IPv6 socket is opened), and the system's resolver for mt-node's four
// bootstrap names, as mt-node at every start. No STUN, no relay, no session, no port mapping: pm_on stays false (it is set
// only by --portmap on, which this tool never parses), so nothing is ever sent to the router (no PCP, NAT-PMP or UPnP).
//   bep44-probe --key FILE --show                  makes the key file when missing (mt-id.h's load_key), prints its public key
//   bep44-probe --key FILE --peer HEX --port N [--raw FILE]
//     commands on standard input, one a line; each answered by one line "R388 {json}" on standard output, with no address:
//     put DAY TAG     this key's record for the peer, UTC day DAY (a get traversal, then a put to the 8 closest with a token)
//     get DAY TAG     the peer's record for this key, day DAY
//     null TAG        a get of a random target nobody put (the control: who answers a get at all)
//     stat            the DHT's counters
//     quit            after every pending answer
//   --raw FILE: every node's answer with its address and id, one JSON line each (to be kept out of anything committed).
#define main mtnode_main_unused
#include "../mt-node.cpp"
#undef main
#include <thread>
#include <mutex>
#include <deque>
#include <iostream>

namespace r388 {
struct Obs { std::string addr, id, client; double t_ans = -1, t_item = -1, t_put = -1; bool ans = false, tok = false, item = false, item_ok = false, dest = false;
             int64_t seq = -1; size_t vlen = 0; int err = 0, put = 0, put_err = 0; std::string emsg, put_emsg; };
struct Op { std::string kind, tag, card; uint32_t day = 0; int lookup = 0; double t0 = 0, t_done = -1; int64_t seq = -1, wall = 0; FrRec rec; std::map<std::string, Obs> nodes; uint64_t out0 = 0, in0 = 0; };
static std::map<int, Op> ops;   // by lookup id
static uint64_t in_bytes = 0;   // every datagram read, with 28 bytes of IPv4 and UDP headers (the sent side is mt-node's own meter: its "network" line, the same 28 added)
static uint64_t net_out() { return meter_lines()[METER_NET].out; }
static std::mutex mu; static std::deque<std::string> inq; static bool in_eof = false;
static FILE * raw = nullptr; static uint8_t S[32]; static std::string own_pk, their_pk; static int64_t seq_last = 0;
static std::string addr_of(const sockaddr_in & a) { char b[64] = "?"; inet_ntop(AF_INET, &a.sin_addr, b, sizeof b); return std::string(b) + ":" + std::to_string(ntohs(a.sin_port)); }
static std::string clean(const std::string & s) { std::string o; for (unsigned char c : s) { if (o.size() >= 60) break; o += (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') ? (char) c : '?'; } return o; }
static std::string client_of(const BVal & v) {   // the answer's top-level "v" (the client's name and version), two letters and two bytes
    const BVal * c = v.get("v"); if (!c || c->t != 's' || c->s.size() < 2) return "-";
    std::string o; for (size_t i = 0; i < 2; i++) { const unsigned char ch = (unsigned char) c->s[i]; o += ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) ? (char) ch : '?'; }
    if (c->s.size() >= 4) o += hex_of((const uint8_t *) c->s.data() + 2, 2); return o;
}
static std::string jstr(const std::string & s) { return "\"" + clean(s) + "\""; }
static std::string idp(const std::string & id) { return id.size() == 20 ? hex_of((const uint8_t *) id.data(), 3) : std::string("------"); }
static int lz_of(const std::string & xk) { int z = 0; for (unsigned char c : xk) { if (!c) { z += 8; continue; } for (int b = 7; b >= 0 && !(c >> b & 1); b--) z++; break; } return z; }
static void out(const std::string & j) { fputs(("R388 " + j + "\n").c_str(), stdout); fflush(stdout); }
static void raw_line(const Op & o, const Obs & b, const char * ev) {
    if (!raw) return; char t[32]; snprintf(t, sizeof t, "%.3f", b.t_ans >= 0 ? b.t_ans : b.t_put);
    fprintf(raw, "{\"wall\":%lld,\"tag\":%s,\"op\":%s,\"ev\":\"%s\",\"addr\":\"%s\",\"id\":\"%s\",\"client\":%s,\"t\":%s,\"tok\":%d,\"item\":%d,\"ok\":%d,\"seq\":%lld,\"vlen\":%zu,\"err\":%d,\"emsg\":%s,\"put\":%d,\"put_err\":%d,\"put_emsg\":%s}\n",
            (long long) time(nullptr), jstr(o.tag).c_str(), jstr(o.kind).c_str(), ev, b.addr.c_str(), b.id.size() == 20 ? hex_of((const uint8_t *) b.id.data(), 20).c_str() : "", jstr(b.client).c_str(), t,
            b.tok ? 1 : 0, b.item ? 1 : 0, b.item_ok ? 1 : 0, (long long) b.seq, b.vlen, b.err, jstr(b.emsg).c_str(), b.put, b.put_err, jstr(b.put_emsg).c_str());
    fflush(raw);
}
static void capture(const sockaddr_in & from, const char * p, size_t n) {   // every answer to one of our lookups, before mt-node's dht_packet takes it
    BVal v; const char * q = p; if (!bdec(q, p + n, v) || v.t != 'd') return;
    const BVal * y = v.get("y"), * tv = v.get("t"); if (!y || y->t != 's' || !tv || tv->t != 's' || y->s == "q") return;
    auto it = dht_tx.find(tv->s); if (it == dht_tx.end()) return;
    const DhtTx tx = it->second; auto ot = ops.find(tx.lookup); if (ot == ops.end()) return;
    Op & o = ot->second; const std::string a = addr_of(from); Obs & b = o.nodes[a]; b.addr = a; const double t = now() - o.t0;
    const std::string cl = client_of(v); if (b.client.empty() || b.client == "-") b.client = cl;
    int ecode = 0; std::string emsg;
    if (y->s == "e") { const BVal * e = v.get("e"); if (e && e->t == 'l' && !e->l.empty() && e->l[0].t == 'i') ecode = (int) e->l[0].i; if (e && e->t == 'l' && e->l.size() > 1 && e->l[1].t == 's') emsg = e->l[1].s; if (!ecode) ecode = -1; }
    if (tx.announce) { b.put = y->s == "r" ? 1 : 2; b.put_err = ecode; b.put_emsg = emsg; b.t_put = t; raw_line(o, b, "put_answer"); return; }
    if (y->s == "e") { b.err = ecode; b.emsg = emsg; b.t_ans = t; raw_line(o, b, "error"); return; }
    const BVal * r = v.get("r"); if (!r || r->t != 'd') return;
    b.ans = true; b.t_ans = t;
    const BVal * idv = r->get("id"); if (idv && idv->t == 's' && idv->s.size() == 20) b.id = idv->s;
    const BVal * tok = r->get("token"); b.tok = tok && tok->t == 's' && !tok->s.empty();
    const BVal * kk = r->get("k"), * sq = r->get("seq"), * sg = r->get("sig"), * vv = r->get("v");
    if (kk && sq && sg && vv) {
        b.item = true; if (vv->t == 's') b.vlen = vv->s.size(); if (sq->t == 'i') b.seq = sq->i;
        b.item_ok = !o.rec.pk.empty() && kk->t == 's' && kk->s == o.rec.pk && sq->t == 'i' && sg->t == 's' && sg->s.size() == 64 && vv->t == 's' &&
                    dncrypto::ed25519_verify((const uint8_t *) sg->s.data(), (const uint8_t *) o.rec.pk.data(), bep44_signed(o.rec.salt, sq->i, vv->s));
        if (b.item_ok && b.t_item < 0) b.t_item = t;
    }
    raw_line(o, b, "answer");
}
static std::string test_card(uint32_t day) {   // what the record seals: a stand-in for the contact card (its length near a real one's)
    std::string c = "R388 test card, day " + std::to_string(day) + ": a throwaway pair's record (directory-spec 10.11, 736 bytes on the DHT)";
    c.resize(420, '.'); return c;
}
static void start_op(const std::vector<std::string> & w) {
    Op o; o.kind = w[0]; o.tag = w.size() > 2 ? w[2] : (w.size() > 1 ? w[1] : std::string("-")); o.wall = (int64_t) time(nullptr); o.t0 = now(); o.out0 = net_out(); o.in0 = in_bytes;
    if (o.kind == "put" && w.size() >= 2) {
        o.day = (uint32_t) strtoul(w[1].c_str(), nullptr, 10); o.rec = fr_rec_keys(S, own_pk, o.day); int64_t q = (int64_t) time(nullptr); if (q <= seq_last) q = seq_last + 1; seq_last = q; o.seq = q;
        o.card = test_card(o.day); const std::string v = fr_rec_seal(o.rec, o.seq, o.card); if (v.size() != FR_PAD + 16) { out("{\"op\":\"put\",\"tag\":" + jstr(o.tag) + ",\"error\":\"seal\"}"); return; }
        uint8_t sig[64]; dncrypto::ed25519_sign(sig, (const uint8_t *) o.rec.sk.data(), (const uint8_t *) o.rec.pk.data(), bep44_signed(o.rec.salt, o.seq, v));
        o.lookup = dht_start_item(sha1(o.rec.pk + o.rec.salt), 2, o.rec.pk, o.rec.salt, v, o.seq, std::string((const char *) sig, 64), "r388 put " + o.tag);
    } else if (o.kind == "get" && w.size() >= 2) {
        o.day = (uint32_t) strtoul(w[1].c_str(), nullptr, 10); o.rec = fr_rec_keys(S, their_pk, o.day); o.card = test_card(o.day);
        o.lookup = dht_start_item(sha1(o.rec.pk + o.rec.salt), 1, o.rec.pk, o.rec.salt, "", 0, "", "r388 get " + o.tag);
    } else if (o.kind == "null") {
        uint8_t tg[20]; os_random(tg, 20); o.lookup = dht_start_item(std::string((const char *) tg, 20), 1, "", "", "", 0, "", "r388 null " + o.tag);
    } else { out("{\"error\":\"unknown command\"}"); return; }
    ops[o.lookup] = o;
}
static std::string report(Op & o, Lookup & L) {   // one op's answer: counts, the 8 closest that answered, no address
    int answered = 0, failed = 0, inflight = 0, tok = 0, holders = 0, items_bad = 0, dest = 0, put_ok = 0, put_e = 0, put_silent = 0; double first_item = -1, put_last = -1;
    std::map<int, int> errs, perrs; std::map<std::string, int> cl_ans, cl_hold;
    for (auto & kv : L.nodes) { if (kv.second.state == 2) answered++; else if (kv.second.state == 3) failed++; else if (kv.second.state == 1) inflight++; }
    for (auto & kv : o.nodes) { const Obs & b = kv.second;
        if (b.err) errs[b.err]++;
        if (b.ans) { cl_ans[b.client]++; if (b.tok) tok++; }
        if (b.item_ok) { holders++; cl_hold[b.client]++; if (first_item < 0 || b.t_item < first_item) first_item = b.t_item; } else if (b.item) items_bad++;
        if (b.dest) { dest++; if (b.put == 1) put_ok++; else if (b.put == 2) { put_e++; perrs[b.put_err]++; } else put_silent++; if (b.put && b.t_put > put_last) put_last = b.t_put; } }
    std::string cl8, ids8, lz8, b42, h8; int n8 = 0, h8n = 0;
    for (auto & kv : L.nodes) { if (n8 >= 8) break; const DhtNode & n = kv.second; if (n.state != 2) continue; n8++;
        auto ob = o.nodes.find(addr_of(n.a)); const bool h = ob != o.nodes.end() && ob->second.item_ok; if (h) h8n++;
        h8 += h ? 'H' : (ob != o.nodes.end() && ob->second.item ? 'x' : '.'); b42 += n.ok42 ? '1' : '0';
        ids8 += std::string(ids8.empty() ? "" : ",") + "\"" + idp(n.id) + "\""; lz8 += std::string(lz8.empty() ? "" : ",") + std::to_string(lz_of(kv.first));
        cl8 += std::string(cl8.empty() ? "" : ",") + jstr(ob != o.nodes.end() ? ob->second.client : std::string("-")); }
    std::string dids, hids; for (auto & kv : o.nodes) { if (kv.second.dest) dids += std::string(dids.empty() ? "" : ",") + "\"" + idp(kv.second.id) + "\""; if (kv.second.item_ok) hids += std::string(hids.empty() ? "" : ",") + "\"" + idp(kv.second.id) + "\""; }
    auto mapj = [](const std::map<int, int> & m) { std::string s; for (auto & kv : m) s += std::string(s.empty() ? "" : ",") + "\"" + std::to_string(kv.first) + "\":" + std::to_string(kv.second); return "{" + s + "}"; };
    auto mapc = [](const std::map<std::string, int> & m) { std::string s; for (auto & kv : m) s += std::string(s.empty() ? "" : ",") + jstr(kv.first) + ":" + std::to_string(kv.second); return "{" + s + "}"; };
    char b[256]; std::string j = "{\"op\":" + jstr(o.kind) + ",\"tag\":" + jstr(o.tag) + ",\"day\":" + std::to_string(o.day) + ",\"wall\":" + std::to_string(o.wall);
    snprintf(b, sizeof b, ",\"lookup_s\":%.2f,\"first_item_s\":%.2f,\"asked\":%d,\"answered\":%d,\"failed\":%d,\"inflight\":%d,\"tok\":%d,\"holders\":%d,\"items_bad\":%d,\"holders8\":%d,\"n8\":%d",
             o.t_done, first_item, L.asked, answered, failed, inflight, tok, holders, items_bad, h8n, n8); j += b;
    snprintf(b, sizeof b, ",\"bytes_out\":%llu,\"bytes_in\":%llu", (unsigned long long) (net_out() - o.out0), (unsigned long long) (in_bytes - o.in0)); j += b;   // (one op at a time a probe in every run: the window is this op's)
    j += ",\"errors\":" + mapj(errs) + ",\"h8\":\"" + h8 + "\",\"b42\":\"" + b42 + "\",\"lz8\":[" + lz8 + "],\"ids8\":[" + ids8 + "],\"cl8\":[" + cl8 + "],\"clients\":" + mapc(cl_ans) + ",\"clients_holding\":" + mapc(cl_hold) + ",\"hold_ids\":[" + hids + "]";
    if (o.kind == "put") { snprintf(b, sizeof b, ",\"seq\":%lld,\"announced\":%d,\"dest\":%d,\"put_ok\":%d,\"put_err\":%d,\"put_silent\":%d,\"put_last_s\":%.2f", (long long) o.seq, L.announced, dest, put_ok, put_e, put_silent, put_last); j += b;
                           j += ",\"put_errors\":" + mapj(perrs) + ",\"dest_ids\":[" + dids + "]"; }
    if (o.kind == "get") { const bool got = !L.got_v.empty(); const bool opened = got && fr_rec_open(o.rec, L.got_seq, L.got_v) == o.card;
                           snprintf(b, sizeof b, ",\"got\":%d,\"got_seq\":%lld,\"got_bytes\":%zu,\"opened\":%d", got ? 1 : 0, (long long) L.got_seq, L.got_v.size(), opened ? 1 : 0); j += b; }
    return j + "}";
}
}   // namespace r388

int main(int argc, char ** argv) {
    using namespace r388;
    std::string keyf, peerh, rawf; int port = 0; size_t ready_n = 16; bool show = false;
    for (int i = 1; i < argc; i++) { const std::string a = argv[i]; auto nx = [&]() { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--key") keyf = nx(); else if (a == "--peer") peerh = nx(); else if (a == "--port") port = atoi(nx().c_str()); else if (a == "--raw") rawf = nx(); else if (a == "--show") show = true;
        else if (a == "--boot") dht_boot_spec = nx(); else if (a == "--ready") ready_n = (size_t) atoi(nx().c_str());   // (the tool's own check against fake_dht.py on 127.0.0.1)
        else { fprintf(stderr, "unknown option %s\n", a.c_str()); return 2; } }
    if (keyf.empty()) { fprintf(stderr, "--key FILE\n"); return 2; }
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    mtid::DevKey k; const std::string ke = mtid::load_key(keyf.c_str(), k); if (!ke.empty()) { fprintf(stderr, "the key: %s\n", ke.c_str()); return 1; }
    own_pk.assign((const char *) k.pk, 32);
    if (show) { printf("%s\n", hex_of(k.pk, 32).c_str()); return 0; }
    if (peerh.size() != 64 || port <= 0 || port > 65535) { fprintf(stderr, "--peer HEX (64) and --port N\n"); return 2; }
    for (size_t i = 0; i < 32; i++) their_pk.push_back((char) strtoul(peerh.substr(2 * i, 2).c_str(), nullptr, 16));
    if (!fr_pair_of(k.sk, k.pk, (const uint8_t *) their_pk.data(), S)) { fprintf(stderr, "a key of small order\n"); return 1; }
    crypto_wipe(k.sk, 64);
    if (!rawf.empty()) { raw = fopen(rawf.c_str(), "ab"); if (!raw) { fprintf(stderr, "cannot open %s\n", rawf.c_str()); return 1; } }
    U = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP); sockaddr_in la{}; la.sin_family = AF_INET; la.sin_addr.s_addr = INADDR_ANY; la.sin_port = htons((uint16_t) port);
    if (U == INVALID_SOCKET || bind(U, (sockaddr *) &la, sizeof la) != 0) { fprintf(stderr, "port %d cannot be had\n", port); return 4; }
    set_nonblock(U); udp_port_g = port; dht_on = true; dht_id.resize(20); os_random((uint8_t *) &dht_id[0], 20);
    std::thread([]() { std::string l; while (std::getline(std::cin, l)) { std::lock_guard<std::mutex> g(mu); inq.push_back(l); } std::lock_guard<std::mutex> g(mu); in_eof = true; }).detach();
    out("{\"ev\":\"start\",\"node\":" + jstr(MT_NODE_VERSION) + ",\"pk\":\"" + hex_of((const uint8_t *) own_pk.data(), 32) + "\",\"port\":" + std::to_string(port) + ",\"portmap\":" + (pm_on ? "1" : "0") + ",\"ipv6\":" + (dht6_sock() ? "1" : "0") + "}");
    bool quit = false, ready = false; int warm = 0; char buf[4096];
    for (;;) {
        fd_set rs; FD_ZERO(&rs); FD_SET(U, &rs); timeval tv{ 0, 5000 }; select((int) U + 1, &rs, nullptr, nullptr, &tv);
        for (;;) { sockaddr_in from{}; socklen_t fl = sizeof from; const int r = (int) recvfrom(U, buf, sizeof buf, 0, (sockaddr *) &from, &fl); if (r <= 0) break; in_bytes += (uint64_t) r + 28;
                   if (buf[0] == 'd') { capture(from, buf, (size_t) r); dht_packet(from, buf, (size_t) r); } }
        dht_tick();
        if (!ready) {   // ready once the bootstrap answered: a first control get (its nodes seed the known list), then "ready"
            bool busy = false; for (auto & kv : ops) if (kv.second.tag == "warm") busy = true;
            static double t_warm = 0; if (!busy && !dht_boot.empty() && dht_known.size() < ready_n && now() >= t_warm) { start_op({ "null", "warm" }); warm++; t_warm = now() + 3; }
            else if (!busy && dht_known.size() >= ready_n) { ready = true; out("{\"ev\":\"ready\",\"known\":" + std::to_string(dht_known.size()) + ",\"warm\":" + std::to_string(warm) + "}"); }
        }
        { std::deque<std::string> take; bool eof = false; { std::lock_guard<std::mutex> g(mu); take.swap(inq); eof = in_eof; }
          for (auto & l : take) { std::vector<std::string> w; size_t i = 0; while (i < l.size()) { while (i < l.size() && isspace((unsigned char) l[i])) i++; size_t j = i; while (j < l.size() && !isspace((unsigned char) l[j])) j++; if (j > i) w.push_back(l.substr(i, j - i)); i = j; }
              if (w.empty()) continue; if (w[0] == "quit") { quit = true; continue; }
              if (w[0] == "stat") { char b[320]; snprintf(b, sizeof b, "{\"ev\":\"stat\",\"known\":%zu,\"sent\":%llu,\"answers\":%llu,\"bep42\":%llu,\"not42\":%llu,\"items_put\":%llu,\"items_put_bad\":%llu,\"items_got\":%llu,\"items_bad\":%llu}", dht_known.size(),
                                     (unsigned long long) dht_sent, (unsigned long long) dht_rcvd, (unsigned long long) dht_n42, (unsigned long long) dht_nnot42, (unsigned long long) items_put_ok, (unsigned long long) items_put_bad, (unsigned long long) items_got, (unsigned long long) items_bad); out(b); continue; }
              start_op(w); }
          if (eof) quit = true; }
        const double t = now();
        for (auto it = ops.begin(); it != ops.end();) { Op & o = it->second; auto lt = lookups.find(o.lookup);
            if (lt == lookups.end()) { out("{\"op\":" + jstr(o.kind) + ",\"tag\":" + jstr(o.tag) + ",\"error\":\"lookup gone\"}"); it = ops.erase(it); continue; }
            Lookup & L = lt->second;
            if (L.done && o.t_done < 0) { o.t_done = t - o.t0;   // the put's 8: the same choice as dht_finish's, made in the same tick (no answer read between)
                if (o.kind == "put") { int kk = 0; for (int pass = 0; pass < 2; pass++) for (auto & kv : L.nodes) if (kk < 8 && kv.second.state == 2 && kv.second.ok42 == (pass == 0) && !kv.second.token.empty()) { Obs & b = o.nodes[addr_of(kv.second.a)]; b.addr = addr_of(kv.second.a); if (b.id.empty()) b.id = kv.second.id; b.dest = true; kk++; } } }
            if (o.t_done >= 0 && t - o.t0 >= o.t_done + (o.kind == "put" ? 5.0 : 1.0)) { if (o.tag != "warm") out(report(o, L)); it = ops.erase(it); continue; }
            ++it; }
        if (quit && ops.empty()) break;
    }
    if (raw) fclose(raw);
    return 0;
}
