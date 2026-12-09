// mt-xc.h: the exams' items handed to this device's node (docs/block-layer-spec.md 8l.9; round 972, 9 Dec 2026). The ledger takes
// an exam's claim from the head's signed bundle as an item of tag 1, and each witness's own record (WREC, mt-draw.h) from that
// witness's bundle as an item of tag 2. The node makes the bundles; this file makes the items and writes each as a file the node
// reads, in the folder of the work count (mt-wc.h: MT_BLOCK_ECONOMY_DIR), beside counts/:
//
//   claims/<EPOCH>/<ID>.xc     "DNXI1" | epoch (u32) | tag (u8: 1 a claim, 2 a witness's record) | form (u8: 0 plain, 1 sealed) |
//                              len (u16) | the item, or the item sealed to rules.txt's `xkey` (len bytes) | BLAKE2b-256 of every
//                              byte before it.   13 + len + 32 bytes; written as <ID>.xc.tmp and renamed.
//   ID: the first 16 bytes of BLAKE2b-256(tag | the item's PLAIN bytes), 32 hex: one item, one name, whatever its form.
//
// A claim is the head's own record on the head's own disk: plain. A witness's record begins with its head's key, and a member's
// disk never holds a head's key readably (block-layer-spec KEY-I3): it is written SEALED to the key the node names (`xkey`), or
// not at all. The claim alone in the head's file, never a witness's record beside it: each witness's record goes by its own node.
//
// OFF by default: nothing here is reached unless MT_BLOCK_ECONOMY=1 and MT_BLOCK_ECONOMY_DIR names a folder, and the claim, the
// seal and the writing need the ledger's pure header beside the tree (mt-wc.h's MT_WC_PAY); without it they are stubs that say so.
//
// CALLED BY A HEAD since round 978, behind two switches (block-layer-spec 8q, "HS3.5a's wiring"): with MT_BLOCK_EXAM_OUTCOME=1 a
// drawn decoy's end is judged, its record gets its outcome part, and with MT_BLOCK_ECONOMY=1 too claim_make and hand_claim run on
// a helper thread (mt-block.cpp's xo_work). Without them claim_make is reached only by the test one-shot `mt-block xc claim`.
// A member's WREC is real today: mt-block.cpp calls hand_wrec where it keeps one.
//
// Nothing here changes what a member computes or what a head sends: an item is written after its record exists.
#pragma once
#include "mt-draw.h"
#include "mt-wc.h"
#include <filesystem>
#include <set>
#include <system_error>

namespace mtxc {

typedef std::string B;
static const size_t XC_FIXED_B = 13, XC_ITEM_MAX = 65535, XC_BUNDLE_ITEM_MAX = 1756;   // a bundle with no count holds one item of 2,000 - 241 - 3 bytes
static const uint8_t TAG_CLAIM = 1, TAG_WREC = 2, FORM_PLAIN = 0, FORM_SEALED = 1;

// ---- the file's bytes (pure, in every build)
struct Item { uint32_t epoch = 0; uint8_t tag = 0, form = 0; B body; };
inline B frame_make(uint32_t epoch, uint8_t tag, uint8_t form, const B & body) {   // empty: a tag, a form or a length the file has no place for
    if ((tag != TAG_CLAIM && tag != TAG_WREC) || (form != FORM_PLAIN && form != FORM_SEALED) || body.empty() || body.size() > XC_ITEM_MAX) return B();
    B b = "DNXI1"; mtdraw::put(b, epoch, 4); b.push_back((char) tag); b.push_back((char) form); mtdraw::put(b, body.size(), 2); b += body; return b + mtdraw::b2b(32, b);
}
inline std::string frame_read(const B & b, Item & out) {
    out = Item(); if (b.size() < XC_FIXED_B + 1 + 32 || b.compare(0, 5, "DNXI1") != 0) return "not an exams' item's file";
    if (mtdraw::b2b(32, b.substr(0, b.size() - 32)) != b.substr(b.size() - 32)) return "an exams' item's file whose hash fails";
    Item x; x.epoch = (uint32_t) mtdraw::get(b, 5, 4); x.tag = (uint8_t) b[9]; x.form = (uint8_t) b[10]; const size_t ln = (size_t) mtdraw::get(b, 11, 2);
    if (b.size() != XC_FIXED_B + ln + 32 || ln == 0) return "an exams' item's file of a wrong size";
    if (x.tag != TAG_CLAIM && x.tag != TAG_WREC) return "an exams' item's file of an unknown tag"; if (x.form != FORM_PLAIN && x.form != FORM_SEALED) return "an exams' item's file of an unknown form";
    x.body = b.substr(XC_FIXED_B, ln); out = x; return "";
}
inline std::string id_of(uint8_t tag, const B & plain) { return mtdraw::hex(mtdraw::b2b(32, B(1, (char) tag) + plain).substr(0, 16)); }
inline std::string path_of(const std::string & dir, uint32_t epoch, const std::string & id) { return dir + "/claims/" + std::to_string(epoch) + "/" + id + ".xc"; }
inline bool wrec_form(const B & w) { return w.compare(0, 5, "DNWR3") == 0 && ((w.size() == 448 && w[5] == 1) || (w.size() == 87 && w[5] == 2)); }   // mt-draw.h's two kinds
inline bool over_bundle(const B & item) { return item.size() > XC_BUNDLE_ITEM_MAX; }
// the file written whole beside its place and renamed over it: "" or why not
inline std::string write_item(const std::string & dir, uint32_t epoch, uint8_t tag, uint8_t form, const B & body, const std::string & id, std::string & path) {
    path.clear(); if (dir.empty()) return "no folder";
    const B b = frame_make(epoch, tag, form, body); if (b.empty()) return "an item the file has no place for";
    const std::string d = dir + "/claims/" + std::to_string(epoch); std::error_code ec; std::filesystem::create_directories(d, ec); if (ec) return "its folder cannot be made";
    const std::string p = path_of(dir, epoch, id), tmp = p + ".tmp";
    FILE * f = fopen(tmp.c_str(), "wb"); if (!f) return "its file cannot be written";
    const bool okw = fwrite(b.data(), 1, b.size(), f) == b.size(); const bool okc = fclose(f) == 0; if (!okw || !okc) return "its file cannot be written";
    std::filesystem::rename(tmp, p, ec); if (ec) return "its file cannot be renamed"; path = p; return "";
}
inline bool hex_any(const std::string & h, size_t bytes) { return mtwc::hex_ok(h, bytes); }

#ifdef MT_WC_PAY
// ================================================================ with the ledger's header
// ---- the head's claim (pure): EXCLAIM's bytes, type 1, from a record WITH its outcome part, the decoy's channel ids and a verdict
// a member (its device key; 1 PASS, 2 FAIL, 3 VOID). Refused, with why, whenever the ledger would drop it for its form: a claim it
// would drop is not made. Nothing of the record is cut or changed (XC-I3). epoch: the record's own time's UTC day.
inline std::string claim_make(const B & exd, const B & head_pk, const std::vector<B> & channels, const std::vector<std::pair<B, uint8_t>> & verdicts, B & claim, uint32_t & epoch) {
    claim.clear(); epoch = 0;
    mtdraw::Exdraw x; std::string why; if (!mtdraw::exd_parse(exd, x, why)) return "its record is not an EXDRAW (" + why + ")";
    if (head_pk.size() != 32 || x.hk != head_pk) return "its record is another head's";
    if (x.result != 1) return "its draw gave no exam";
    if (!x.has_out) return "its record has no outcome part (written at the decoy's end)";
    if (channels.size() > dnecon::EXC_LIST_MAX) return "more than 16 channels"; for (auto & c : channels) if (c.size() != 16) return "a channel id that is not 16 bytes";
    if (verdicts.size() > dnecon::EXC_LIST_MAX) return "more than 16 members";
    uint8_t n[4] = { 0, 0, 0, 0 }; std::vector<std::pair<B, uint8_t>> hv; std::set<B> seen;
    for (auto & v : verdicts) {
        if (v.first.size() != 32) return "a member's key that is not 32 bytes"; if (v.second < dnecon::EX_PASS || v.second > dnecon::EX_VOID) return "a verdict that is not PASS, FAIL or VOID";
        const B h = dnecon::key_hash16(v.first); if (!seen.insert(h).second) return "a member named twice"; n[v.second]++; hv.push_back({ h, v.second });
    }
    if (n[dnecon::EX_PASS] != x.out.pass || n[dnecon::EX_FAIL] != x.out.fail || n[dnecon::EX_VOID] != x.out.vd) return "its verdicts are not its outcome part's counts";
    const size_t size = 8 + exd.size() + 2 + 16 * channels.size() + 17 * verdicts.size();
    if (size > XC_ITEM_MAX) return std::to_string(size) + " bytes: more than an item of a bundle can be";
    const B b = dnecon::exclaim_make(1, exd, channels, hv); dnecon::ExClaim chk;
    if (b.size() != size || !dnecon::exclaim_read(b, chk).empty() || chk.exdraw != exd) return "a claim the ledger's own reader refuses";
    claim = b; epoch = (uint32_t) (x.t / 86400000ull); return "";
}
// the claim's file (form 0). 0 written (say: the line of the 1,756 bytes when it is over a bundle's room, else empty); 1 the switch
// is off (nothing); 2 not written (why)
inline int hand_claim(const B & claim, uint32_t epoch, std::string & path, std::string & say, std::string & why) {
    path.clear(); say.clear(); why.clear(); if (!mtwc::on()) return 1;
    const std::string e = write_item(mtwc::dir(), epoch, TAG_CLAIM, FORM_PLAIN, claim, id_of(TAG_CLAIM, claim), path); if (!e.empty()) { why = e; return 2; }
    if (over_bundle(claim)) say = std::to_string(claim.size()) + " bytes: over the 1,756 a bundle carries today; it waits in its file for the larger carriage (economy-protocol-spec 17.2)";
    return 0;
}
// ---- a witness's record (pure): the item sealed to the node's key
inline std::string wrec_seal(const B & xkey32, const B & wrec, const uint8_t eph_sk[32], B & sealed) {
    sealed.clear(); if (!wrec_form(wrec)) return "not a WREC"; if (xkey32.size() != 32) return "the rules file names no xkey (the node's key for what is handed over)"; if (!eph_sk) return "no random bytes for its seal";
    return dnecon::seal(xkey32, wrec, B((const char *) eph_sk, 32), sealed);
}
// the member, where it keeps a WREC: 0 written; 1 the switch is off (nothing); 2 not written (why): the record stays in memory alone
inline int hand_wrec(const B & wrec, uint64_t now, const uint8_t eph_sk[32], std::string & path, std::string & why) {
    path.clear(); why.clear(); if (!mtwc::on()) return 1;
    const mtwc::Rules r = mtwc::rules_cached(); if (!r.ok) { why = r.why; return 2; }   // round 973 (block-layer-spec 8l.12): read again only when the file changed
    B sealed; std::string e = wrec_seal(r.xkey, wrec, eph_sk, sealed); if (!e.empty()) { why = e; return 2; }
    e = write_item(mtwc::dir(), (uint32_t) (now / 86400), TAG_WREC, FORM_SEALED, sealed, id_of(TAG_WREC, wrec), path); if (!e.empty()) { why = e; return 2; }
    return 0;
}
inline std::string open_item(const Item & x, const B & secret32, B & plain) {   // a form 1 opened with the node's secret (the test one-shot's, and the selftest's)
    if (x.form == FORM_PLAIN) { plain = x.body; return ""; } return dnecon::seal_open(secret32, x.body, plain);
}
inline bool pay_built() { return true; }
#else
// ================================================================ without the ledger's header: the same names, nothing behind them
inline std::string claim_make(const B &, const B &, const std::vector<B> &, const std::vector<std::pair<B, uint8_t>> &, B & claim, uint32_t & epoch) { claim.clear(); epoch = 0; return mtwc::not_built(); }
inline int hand_claim(const B &, uint32_t, std::string & path, std::string & say, std::string & why) { path.clear(); say.clear(); why.clear(); return 1; }
inline int hand_wrec(const B &, uint64_t, const uint8_t *, std::string & path, std::string & why) { path.clear(); why.clear(); return 1; }
inline std::string open_item(const Item & x, const B &, B & plain) { if (x.form == FORM_PLAIN) { plain = x.body; return ""; } plain.clear(); return mtwc::not_built(); }
inline bool pay_built() { return false; }
#endif

// ---- a test one-shot (named): mt-block xc claim|wrec|open|pub ... (block-layer-spec 8l.9)
//   xc claim <record file> <KEYHEX:V[,KEYHEX:V...]|-> [<CHANNELHEX[,CHANNELHEX...]>]   a claim's file from a record with an outcome part
//                                                   (the record's head key taken as the caller's; nothing signed, no signature judged)
//   xc wrec <wrec file>                             one WREC handed over as a member does (sealed to rules.txt's xkey)
//   xc open <file> [<secret, 64 hex>]               a file's epoch, tag, form and item (a sealed one opened with the secret)
//   xc pub <secret, 64 hex>                         the X25519 public key of a secret, for a lab xkey line
inline std::vector<std::string> comma(const std::string & s) { std::vector<std::string> o; size_t a = 0; for (;;) { const size_t b = s.find(',', a); o.push_back(s.substr(a, b == std::string::npos ? std::string::npos : b - a)); if (b == std::string::npos) break; a = b + 1; } return o; }
inline int cmd(int argc, char ** argv) {
    const std::string verb = argc >= 3 ? argv[2] : "";
    if (verb == "pub" && argc == 4 && hex_any(argv[3], 32)) {
        const B s = mtwc::unhex(argv[3]); uint8_t pk[32]; crypto_x25519_public_key(pk, (const uint8_t *) s.data()); printf("%s\n", mtwc::hex(B((const char *) pk, 32)).c_str()); return 0;
    }
    if (verb == "open" && (argc == 4 || (argc == 5 && hex_any(argv[4], 32)))) {
        std::string by; if (!mtdraw::read_file(argv[3], by, 131072)) { fprintf(stderr, "xc open: %s cannot be read\n", argv[3]); return 1; }
        Item x; const std::string e = frame_read(by, x); if (!e.empty()) { fprintf(stderr, "xc open: %s\n", e.c_str()); return 1; }
        const bool tried = x.form == FORM_SEALED && argc == 5; B plain; std::string oe;   // a sealed item with no secret given: its frame and its sealed bytes alone
        if (x.form == FORM_PLAIN) plain = x.body; else if (tried) oe = open_item(x, mtwc::unhex(argv[4]), plain);
        const bool item = x.form == FORM_PLAIN || (tried && oe.empty());
        printf("epoch %u tag %u form %u len %zu %s %s\n", (unsigned) x.epoch, (unsigned) x.tag, (unsigned) x.form, x.body.size(), item ? "item" : "sealed", mtwc::hex(item ? plain : x.body).c_str());
        if (!oe.empty()) fprintf(stderr, "xc open: %s\n", oe.c_str());
        return oe.empty() ? 0 : 1;
    }
    if (verb == "claim" && (argc == 5 || argc == 6)) {
        if (!mtwc::on()) { fprintf(stderr, "xc claim: nothing written: %s\n", mtwc::built() ? "MT_BLOCK_ECONOMY=1 and MT_BLOCK_ECONOMY_DIR are not both set" : mtwc::not_built()); return 2; }
        std::string rec; if (!mtdraw::read_file(argv[3], rec, 131072)) { fprintf(stderr, "xc claim: %s cannot be read\n", argv[3]); return 1; }
        std::vector<std::pair<B, uint8_t>> vs; std::vector<B> chs;
        if (std::string(argv[4]) != "-") for (auto & t : comma(argv[4])) { if (t.size() != 66 || t[64] != ':' || !hex_any(t.substr(0, 64), 32) || t[65] < '1' || t[65] > '9') { fprintf(stderr, "xc claim: a verdict is KEYHEX:V (64 hex, then 1 PASS, 2 FAIL or 3 VOID)\n"); return 2; } vs.push_back({ mtwc::unhex(t.substr(0, 64)), (uint8_t) (t[65] - '0') }); }
        if (argc == 6) for (auto & t : comma(argv[5])) { if (!hex_any(t, 16)) { fprintf(stderr, "xc claim: a channel is 32 hex\n"); return 2; } chs.push_back(mtwc::unhex(t)); }
        mtdraw::Exdraw x; std::string why; const B hk = mtdraw::exd_parse(rec, x, why) ? x.hk : B();
        B claim; uint32_t ep = 0; const std::string e = claim_make(rec, hk, chs, vs, claim, ep); if (!e.empty()) { if (e.find("more than an item of a bundle can be") != std::string::npos) printf("XC claim: %s: not written\n", e.c_str()); else fprintf(stderr, "xc claim: not made: %s\n", e.c_str()); return 1; }
        std::string path, say, wy; const int r = hand_claim(claim, ep, path, say, wy); if (r != 0) { fprintf(stderr, "xc claim: not written: %s\n", wy.c_str()); return 1; }
        printf("XC claim: written %s (%zu bytes, epoch %u, %zu channels, %zu members; block-layer-spec 8l.9)\n", path.c_str(), claim.size(), (unsigned) ep, chs.size(), vs.size());
        if (!say.empty()) printf("XC claim: %s\n", say.c_str());
        return 0;
    }
    if (verb == "wrec" && argc == 4) {
        if (!mtwc::on()) { fprintf(stderr, "xc wrec: nothing written: %s\n", mtwc::built() ? "MT_BLOCK_ECONOMY=1 and MT_BLOCK_ECONOMY_DIR are not both set" : mtwc::not_built()); return 2; }
        std::string w; if (!mtdraw::read_file(argv[3], w, 4096)) { fprintf(stderr, "xc wrec: %s cannot be read\n", argv[3]); return 1; }
        uint8_t es[32]; const bool rnd = mtid::os_random(es, 32); std::string path, why; const int r = hand_wrec(w, (uint64_t) time(nullptr), rnd ? es : nullptr, path, why); crypto_wipe(es, 32);
        if (r != 0) { printf("XC wrec: not handed to the node (%s): kept in memory alone\n", why.c_str()); return 1; }
        printf("XC wrec: written %s (block-layer-spec 8l.9)\n", path.c_str()); return 0;
    }
    fprintf(stderr, "usage: mt-block xc claim <record file> <KEYHEX:V[,...]|-> [<CHANNELHEX[,...]>] | xc wrec <wrec file> | xc open <file> [<secret, 64 hex>] | xc pub <secret, 64 hex>   (a test one-shot: block-layer-spec 8l.9)\n");
    return 2;
}

// ---- the selftest's pure checks (no file, no socket, no clock): true, and what was checked
inline bool selftest(std::string & what) {
    bool ok = true;
    {   // the file's bytes
        const B it = "an item of nineteen", f = frame_make(20000, TAG_WREC, FORM_SEALED, it); Item x;
        ok = ok && f.size() == XC_FIXED_B + it.size() + 32 && frame_read(f, x).empty() && x.epoch == 20000 && x.tag == TAG_WREC && x.form == FORM_SEALED && x.body == it;
        B a = f; a[0] = 'X'; B h = f; h[14] = (char) (h[14] ^ 1);
        B ln = f.substr(0, f.size() - 32); ln[11] = (char) (ln[11] + 1); ln += mtdraw::b2b(32, ln);                         // a length that is not the file's, under a good hash
        B tg = f.substr(0, f.size() - 32); tg[9] = 3; tg += mtdraw::b2b(32, tg);                                           // an unknown tag, under a good hash
        ok = ok && !frame_read(a, x).empty() && !frame_read(h, x).empty() && !frame_read(ln, x).empty() && !frame_read(tg, x).empty() && !frame_read(f.substr(0, 20), x).empty();
        ok = ok && frame_make(1, 3, 0, it).empty() && frame_make(1, 1, 2, it).empty() && frame_make(1, 1, 0, B()).empty() && frame_make(1, 1, 0, B(XC_ITEM_MAX + 1, 'x')).empty() && !frame_make(1, 1, 0, B(XC_ITEM_MAX, 'x')).empty();
        ok = ok && id_of(1, it) == id_of(1, it) && id_of(1, it) != id_of(2, it) && id_of(1, it) != id_of(1, it + "x") && id_of(1, it).size() == 32 && path_of("d", 7, "ab") == "d/claims/7/ab.xc";
        ok = ok && !over_bundle(B(1756, 'x')) && over_bundle(B(1757, 'x')) && wrec_form(B("DNWR3\x01", 6) + B(442, 'w')) && wrec_form(B("DNWR3\x02", 6) + B(81, 'w')) && !wrec_form(B("DNWR3\x02", 6) + B(442, 'w')) && !wrec_form(B(87, 'w'));
    }
    {   // the count's time against its own epoch (8l.2); the tier's names (8l.5); rules.txt's xkey line (8l.7)
        const uint64_t S = 20000ull * 86400;
        ok = ok && mtwc::time_in_epoch(20000, S, 600) && mtwc::time_in_epoch(20000, S - 600, 600) && !mtwc::time_in_epoch(20000, S - 601, 600) && mtwc::time_in_epoch(20000, S + 86400 + 599, 600)
                && !mtwc::time_in_epoch(20000, S + 86400 + 600, 600) && mtwc::time_in_epoch(0, 0, 600) && !mtwc::time_in_epoch(1, 85799, 600) && mtwc::time_in_epoch(0xffffffffu, 0xffffffffull * 86400 + 5, 600);
        ok = ok && mtwc::tier_no("max") == 1 && mtwc::tier_no("Fast") == 2 && mtwc::tier_no("MEDIUM") == 3 && mtwc::tier_no("slow") == 4 && mtwc::tier_no("") == 0 && mtwc::tier_no("turbo") == 0 && mtwc::tier_no("maxx") == 0;
        const std::string ca(64, 'a'), cb(64, 'b'), k1(64, '1');
        const mtwc::Rules r0 = mtwc::rules_parse("net " + ca + " " + cb + "\n"), r1 = mtwc::rules_parse("net " + ca + " " + cb + "\nxkey " + k1 + "\n");
        ok = ok && r0.ok && r0.xkey.empty() && r0.skipped == 0 && r1.ok && r1.xkey == B(32, (char) 0x11) && !mtwc::rules_parse("net " + ca + " " + cb + "\nxkey " + k1 + "\nxkey " + k1 + "\n").ok && !mtwc::rules_parse("net " + ca + " " + cb + "\nxkey " + k1.substr(2) + "\n").ok;
    }
#ifdef MT_WC_PAY
    {   // a head's claim from a record with its outcome part; its refusals; the 2,000-byte bundle
        using namespace mtdraw;
        uint8_t sd[32]; auto mk = [&](int b) { mtid::DevKey k; for (int i = 0; i < 32; i++) sd[i] = (uint8_t) (i * 3 + b); mtid::ed25519_keypair(sd, k.sk, k.pk); return k; };
        const mtid::DevKey head = mk(1), other = mk(2), m1 = mk(3), m2 = mk(4);
        auto record = [&](int full, uint8_t result, int pass, int fail, int vd, bool with_out, const mtid::DevKey & hd) {
            Exdraw x; x.t = 20000ull * 86400000ull + 5000; x.conv = std::string(8, '\x21'); x.model = std::string(16, '\x0c'); x.chain = zeros(32); x.form = 2; x.s = std::string(32, '\x05'); x.c = c_of(x.s);
            x.j = 1; x.p1 = 300; x.n_h = 39000002; x.n_vh = 39000000; x.r = 0; x.sigma_r = zeros(48); x.e = 150; x.B = 1; x.U = 3; x.cal = 1000; x.N = 0; x.epoch = 0; x.result = result;
            for (int i = 0; i < full; i++) { Entry f; f.key = std::string(32, (char) (0x40 + i)); f.n_m = 39000003; f.n_vm = 0; f.svm = zeros(48); f.sig_w = std::string(64, '\x07'); f.status = 1; f.arrival = 400; f.vote = std::string(196, '\x08'); x.full.push_back(f); }
            std::string rec = exd_seal(x, hd);
            if (with_out) { Outcome o; o.c16 = x.c.substr(0, 16); o.decoy_id = std::string(8, '\x31'); o.first_join = 39000040; o.turns = 3; o.procs = 1; o.outcome = 1; o.blocks = { { 1, 1 } }; o.pass = (uint8_t) pass; o.fail = (uint8_t) fail; o.vd = (uint8_t) vd; rec += out_seal(o, hd); }
            return rec;
        };
        const B hk = key_of(head), ch1 = std::string(16, '\x51'); const std::vector<std::pair<B, uint8_t>> v2 = { { key_of(m1), 1 }, { key_of(m2), 2 } };
        const B rec = record(1, 1, 1, 1, 0, true, head); B claim; uint32_t ep = 0; dnecon::ExClaim c;
        ok = ok && rec.size() == 327 + 361 + 111 && claim_make(rec, hk, { ch1 }, v2, claim, ep).empty() && ep == 20000 && claim.size() == 8 + rec.size() + 2 + 16 + 34 && !over_bundle(claim)
                && dnecon::exclaim_read(claim, c).empty() && c.type == 1 && c.exdraw == rec && c.decoy.size() == 1 && c.decoy[0] == ch1 && c.verdicts.size() == 2
                && c.verdicts[0].first == dnecon::key_hash16(key_of(m1)) && c.verdicts[0].second == dnecon::EX_PASS && c.verdicts[1].first == dnecon::key_hash16(key_of(m2)) && c.verdicts[1].second == dnecon::EX_FAIL;
        { B part; dnecon::xitem(part, TAG_CLAIM, claim); ok = ok && part.size() == claim.size() + 3 && (uint8_t) part[0] == dnecon::XI_EXCLAIM && TAG_WREC == dnecon::XI_WREC && XC_BUNDLE_ITEM_MAX == dnecon::BUNDLE_MAX_B - dnecon::BUNDLE7_MIN_B - 3; }
        B q; uint32_t e2 = 0;
        ok = ok && claim_make(record(1, 1, 1, 1, 0, false, head), hk, { ch1 }, v2, q, e2).find("no outcome part") != std::string::npos && q.empty()
                && claim_make(rec, hk, { ch1 }, { { key_of(m1), 1 }, { key_of(m2), 1 } }, q, e2).find("not its outcome part's counts") != std::string::npos
                && claim_make(rec, hk, { ch1 }, { { key_of(m1), 1 }, { key_of(m1), 2 } }, q, e2).find("named twice") != std::string::npos
                && claim_make(rec, key_of(other), { ch1 }, v2, q, e2).find("another head's") != std::string::npos
                && claim_make(record(1, 0, 1, 1, 0, true, head), hk, { ch1 }, v2, q, e2).find("gave no exam") != std::string::npos
                && claim_make(rec, hk, { ch1.substr(1) }, v2, q, e2).find("not 16 bytes") != std::string::npos
                && claim_make(rec, hk, { ch1 }, { { key_of(m1), 1 }, { key_of(m2), 4 } }, q, e2).find("not PASS, FAIL or VOID") != std::string::npos
                && claim_make(rec.substr(0, 100), hk, { ch1 }, v2, q, e2).find("not an EXDRAW") != std::string::npos
                && claim_make(rec, hk, std::vector<B>(17, ch1), v2, q, e2).find("more than 16 channels") != std::string::npos;
        { std::vector<std::pair<B, uint8_t>> many; for (int i = 0; i < 17; i++) many.push_back({ std::string(32, (char) (0x60 + i)), 1 }); ok = ok && claim_make(record(1, 1, 17, 0, 0, true, head), hk, { ch1 }, many, q, e2).find("more than 16 members") != std::string::npos; }
        const std::vector<std::pair<B, uint8_t>> v1 = { { key_of(m1), 1 } };   // one member, one channel: three full witnesses fit a bundle, four do not (and are made whole all the same)
        B c3, c4; ok = ok && claim_make(record(3, 1, 1, 0, 0, true, head), hk, { ch1 }, v1, c3, e2).empty() && c3.size() == 1564 && !over_bundle(c3)
                && claim_make(record(4, 1, 1, 0, 0, true, head), hk, { ch1 }, v1, c4, e2).empty() && c4.size() == 1925 && over_bundle(c4) && dnecon::exclaim_read(c4, c).empty() && c.exdraw.size() == 327 + 4 * 361 + 111;
        // a witness's record: sealed to the node's key, opened by its secret, its head's key not readable in the file
        uint8_t xs[32], xp[32]; { const B s = dnecon::blake("mt-xc selftest: a node's key for what is handed over"); memcpy(xs, s.data(), 32); crypto_x25519_public_key(xp, xs); }
        Wrec w; w.kind = 2; w.hk = hk; w.mk = key_of(m1); w.conv = std::string(8, '\x21'); w.why = 1; w.steps = 7; w.first_pos = 0; const B wb = wrec_bytes(w); const uint8_t eph[32] = { 3 };
        B sealed, plain; Item it;
        ok = ok && wb.size() == 87 && wrec_form(wb) && wb.find(hk) != std::string::npos && wrec_seal(B((const char *) xp, 32), wb, eph, sealed).empty() && sealed.size() == 87 + 48;
        const B file = frame_make(20000, TAG_WREC, FORM_SEALED, sealed);
        ok = ok && file.find(hk) == std::string::npos && frame_read(file, it).empty() && it.form == FORM_SEALED && open_item(it, B((const char *) xs, 32), plain).empty() && plain == wb
                && !open_item(it, dnecon::blake("another secret"), plain).empty() && !wrec_seal(B(), wb, eph, sealed).empty() && !wrec_seal(B((const char *) xp, 32), wb, nullptr, sealed).empty() && !wrec_seal(B((const char *) xp, 32), wb.substr(1), eph, sealed).empty();
        ok = ok && id_of(TAG_WREC, wb).size() == 32;
    }
    {   // a count's time against the count's own epoch, at a member; a plain head's tier in its count
        const std::string ca(64, 'a'), cb(64, 'b'), mh = "000102030405060708090a0b0c0d0e0f";
        mtwc::Rules r = mtwc::rules_parse("net " + ca + " " + cb + "\nactive " + mh + " 1000000 2000000 3000000 4000000\n");
        const dnecon::Key head = dnecon::key_from_seed(dnecon::blake("mt-xc selftest: a head")), mem = dnecon::key_from_seed(dnecon::blake("mt-xc selftest: a member")), tk = dnecon::key_from_seed(dnecon::blake("mt-xc selftest: a ticket key"));
        r.tkey[mtwc::TKEY_ANY] = tk.pub(); const mtwc::Slice sl = mtwc::slice_of(r, mh, 4, 11, 4, 0, 16); const dnecon::Net net = mtwc::net_of(r);
        const uint32_t ep = 20000; const uint64_t D = 86400, mid = (uint64_t) (ep + 1) * D; const uint8_t eph[32] = { 1 }; std::string line;
        auto begin = [&](mtwc::MemSess & mw, const char * id) { const B t = dnecon::pticket_make(tk, net, ep, dnecon::blake(id).substr(0, 16), dnecon::ticket_head_hash(head.pub()), 1ull << 40);
            return mtwc::member_begin(mw, r, sl, head.pub(), mem.pub(), t, dnecon::blake(std::string("mt-xc channel ") + id).substr(0, 16), (uint64_t) ep * D + 3600).empty(); };
        auto count = [&](mtwc::MemSess & mw, uint32_t cep, uint64_t t, uint8_t tier) { dnecon::WCount c; c.kind = 1; c.epoch = cep; c.channel = mw.s.channel; c.seq = mw.s.last_seq + 1; c.worker = mw.s.worker; c.receiver = head.pub(); c.ticket = mw.s.ticket;
            c.model = mw.s.model; c.first = mw.s.first; c.units = mw.s.units; c.A = mw.s.A; c.amount = mw.b.served; c.tier = tier; c.m = 1000; c.time = t; return dnecon::wcount_make(head, net, c); };
        mtwc::MemSess mw; ok = ok && sl.ok && begin(mw, "x1"); mtwc::member_served(mw, 10);
        // five minutes past midnight: a count of yesterday's epoch timed 11:40 into today (the head's clock ahead): the ledger would drop it; one timed 8:20 in: kept
        ok = ok && mtwc::member_msg(mw, mtwc::T_WCOUNT, count(mw, ep, mid + 700, 0), mid + 300, 0, eph, line) == 0 && mw.kept == 0 && mw.dropped == 1 && line.find("outside its own epoch") != std::string::npos;
        ok = ok && mtwc::member_msg(mw, mtwc::T_WCOUNT, count(mw, ep, mid + 500, 0), mid + 300, 0, eph, line) == 0 && mw.kept == 1 && mw.dropped == 1;
        // four minutes before midnight: a count of tomorrow's epoch timed 12:20 before it: dropped; one timed 5:40 before it, of tier 2: kept (the member judges no tier)
        mtwc::member_served(mw, 10);
        ok = ok && mtwc::member_msg(mw, mtwc::T_WCOUNT, count(mw, ep + 1, mid - 740, 0), mid - 240, 0, eph, line) == 0 && mw.kept == 1 && mw.dropped == 2 && line.find("outside its own epoch") != std::string::npos;
        ok = ok && mtwc::member_msg(mw, mtwc::T_WCOUNT, count(mw, ep + 1, mid - 340, 2), mid - 240, 0, eph, line) == 0 && mw.kept == 2 && mw.dropped == 2 && mw.b.counted == 20;
        // the head's own tier in its counts: set once at a plain head's start, 0 otherwise
        const B t9 = dnecon::pticket_make(tk, net, ep, dnecon::blake("x9").substr(0, 16), dnecon::ticket_head_hash(head.pub()), 1ull << 40); dnecon::PTicket p9; mtwc::HeadSess hw;
        ok = ok && dnecon::pticket_read(t9, p9).empty() && mtwc::head_tier_ref() == 0;
        mtwc::head_begin(hw, r, sl, head.pub(), t9, p9, dnecon::blake("mt-xc channel x9").substr(0, 16), ep); ok = ok && hw.ch.c.tier == 0;
        mtwc::head_tier_ref() = 2; mtwc::head_begin(hw, r, sl, head.pub(), t9, p9, dnecon::blake("mt-xc channel x9").substr(0, 16), ep); ok = ok && hw.ch.c.tier == 2 && hw.ch.c.m == 1000; mtwc::head_tier_ref() = 0;
    }
    what = "an exams' item's file made and read, five refusals, its name and its epoch's place; a count's time against its own epoch (8 cases), a tier's number by its name (7), rules.txt's xkey line (4 forms); through the ledger's header: a head's claim from a record with its outcome part read back by the ledger's own reader, ten refusals (no outcome part, counts that differ, a member twice, another head's, no exam, sizes), three full witnesses within a bundle's 1,756 bytes and four over it made whole, a witness's record sealed to the node's key, opened by its secret and its head's key not readable in the file, a count of another day's epoch timed more than ten minutes outside it dropped at a member and one inside kept (both sides of midnight), a plain head's tier in its count";
#else
    what = std::string("an exams' item's file made and read, five refusals, its name and its epoch's place; a count's time against its own epoch (8 cases), a tier's number by its name (7), rules.txt's xkey line (4 forms); THE PAY PATH IS ") + mtwc::not_built() + ": no claim is made, no witness's record is handed over, no count is read";
#endif
    return ok;
}

}   // namespace mtxc
