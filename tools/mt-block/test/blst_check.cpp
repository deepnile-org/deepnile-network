// blst_check: SX5 (hs-o3-design 7; block-layer-spec 8n.2; HS3.7, round 680): drand quicknet's rounds verified with blst v0.3.17 (round 683: its C
// with its Windows assembly by ml64, tools\mt-block\blst and build\win64), through mt-draw.h built with MT_DRAW_BLST. No model, no network, no card.
//   blst_check sx5 [vector]    every case of SX5 that is here, one line each, "SX5 ... ok" or WRONG; exit 0 when all hold; round 772: vector, the
//                              G2 vector's beacon file (tools\mt-block\test\vectors\g2-outside-subgroup.json), read as bin-check's beacon check reads one;
//                              round 830: drand's default chain's and evmnet's exact /info bytes (hs-o3-design A.5) refused
// Built: cl /c /O2 /MD /W3 /D__BLST_NO_ASM__ ..\blst\src\server.c /Fo:blst-server.obj
//        cl /O2 /EHsc /std:c++17 /MD /W3 /utf-8 /DMT_DRAW_BLST blst_check.cpp ..\..\crypto\monocypher\monocypher.c blst-server.obj /Fe:blst_check.exe
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef MT_DRAW_BLST
#error "blst_check is built with MT_DRAW_BLST"
#endif
#include "../mt-wit.h"
#include <cstdlib>

using namespace mtdraw;

static int bad = 0;
static void line(const char * name, bool ok, const std::string & what) { if (!ok) bad++; printf("SX5 %-34s %s  %s\n", name, ok ? "ok" : "WRONG", what.c_str()); }
static std::string uh(const char * h) { std::string o; const size_t n = strlen(h) / 2; if (!unhexs(h, n, o)) { printf("bad hex in the test\n"); exit(2); } return o; }
int main(int argc, char ** argv) {
    if (argc < 2 || std::string(argv[1]) != "sx5") { printf("usage: blst_check sx5 [the G2 vector's beacon file]\n"); return 2; }
    const std::string K = uh("83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a");
    const std::string S42 = uh("95a9f9f5b231b7714de1553105d8ffdf3dcda24cfdb1e689319bccf79a9c8ce430a91b811fbfaf763900bc998b5d686a");
    const std::string D = QUICKNET_DST;
    auto w = [&](const std::string & k, uint64_t n, const std::string & s) { const int x = bls_why(k, D, n, s); return std::to_string(x) + " (" + bls_why_name(x) + ")"; };
    int x = bls_why(K, D, 42, S42);
    line("round 42 verifies", x == 0, w(K, 42, S42));
    line("its randomness", hex(sha256(S42)) == "8ada64bae5c6c0f5540a6a13af56e663240edfbd2c76ac6a8f27671eb7259ce3", hex(sha256(S42)));
    line("round 41 with 42's signature", bls_why(K, D, 41, S42) == 11, w(K, 41, S42));
    { std::string k2 = K; k2[60] ^= 1; const int y = bls_why(k2, D, 42, S42); line("another key (one byte changed)", y != 0, std::to_string(y) + " (" + bls_why_name(y) + ")"); }
    { const std::string g = uh("800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004");   // (4, y): on the curve, not in G1
      line("a G1 curve point outside the subgroup", bls_why(K, D, 42, g) == 9, w(K, 42, g)); }
    const std::string G2OUT = uh("a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002");   // round 772: on E2 (x = (2, 0), y the larger), not in G2 (experiments\r772-g2-vector.py: r * P is not infinity)
    line("a G2 curve point outside the subgroup (the key)", bls_why(G2OUT, D, 42, S42) == 4, w(G2OUT, 42, S42));
    if (argc >= 3) {   // round 772: the vector's beacon file, as tools\release\bin-check.cpp's beacon check reads one (cfg_of without the test switch, then the key's checks)
        std::string t; const bool rd = read_file(argv[2], t, 1 << 16); const mtwit::Cfg cf = mtwit::cfg_of(rd, t, false);
        const int x2 = cf.on && cf.b.chains.size() == 1 ? bls_why(cf.b.chains[0].key, cf.b.chains[0].dst, 1, std::string(48, '\0')) : -1;
        line("the G2 vector's file: its key not in G2", x2 == 4 && cf.b.chains[0].key == G2OUT, !cf.on ? "cfg_of off: " + cf.why : std::to_string(x2) + " (" + bls_why_name(x2) + ")"); }
    {   // round 772: the default chain's and evmnet's schemes and a G1 key's 48 bytes, refused by the beacon file's reader (their exact bytes: named, not here)
        auto bfile = [&](const std::string & scheme, const std::string & keyhex) { return std::string("{\"v\":2,\"chains\":[{\"name\":\"x\",\"hash\":\"") + std::string(64, 'd') + "\",\"key\":\"" + keyhex
            + "\",\"period\":3,\"genesis\":1692803367,\"scheme\":\"" + scheme + "\",\"dst\":\"" + D + "\",\"from_t\":0,\"until_t\":0}],\"relays\":[\"http://api.drand.sh\"],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}"; };
        const Beacon b1 = parse_beacon(bfile("pedersen-bls-chained", hex(K))), b2 = parse_beacon(bfile("bls-bn254-unchained-on-g1", hex(K))), b3 = parse_beacon(bfile(QUICKNET_SCHEME, hex(K).substr(0, 96)));
        line("the default chain's scheme", !b1.ok && b1.why == "a scheme other than the two named", b1.ok ? "taken" : b1.why);
        line("evmnet's scheme", !b2.ok && b2.why == "a scheme other than the two named", b2.ok ? "taken" : b2.why);
        line("a 48-byte key (a G1 key's length)", !b3.ok && b3.why == "a chain's key is not 192 lower-case hex", b3.ok ? "taken" : b3.why); }
    {   // round 830 (hs-o3-design A.5; open item G.36 (o)): the default chain's and evmnet's exact /info bytes, read on 3 Dec 2026 from both relays
        const char * DEF_H = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce";
        const char * DEF_K = "868f005eb8e6e4ca0a47c8a77ceaa5309a47978a7c71bc5cce96366b5d7a569937c529eeda66c7293784a9402801af31";
        const char * EVM_H = "04f1e9062b8a81f848fded9c12306733282b2727ecced50032187751166ec8c3";
        const char * EVM_K = "07e1d1d335df83fa98462005690372c643340060d205306a9aa8106b6bd0b3820557ec32c2ad488e4d4f6008f89a346f18492092ccc0d594610de2732c8b808f"
                             "0095685ae3a85ba243747b1b2f426049010f6b73a0cf1d389351d5aaaa1047f6297d3a4f9749b33eb2d904c9d9ebf17224150ddd7abd7567a9bec6c74480ee0b";
        auto cfile = [&](const char * name, const char * hh, const char * kk, int per, long long gen, const char * scheme) { return std::string("{\"v\":2,\"chains\":[{\"name\":\"") + name
            + "\",\"hash\":\"" + hh + "\",\"key\":\"" + kk + "\",\"period\":" + std::to_string(per) + ",\"genesis\":" + std::to_string(gen) + ",\"scheme\":\"" + scheme + "\",\"dst\":\"" + D
            + "\",\"from_t\":0,\"until_t\":0}],\"relays\":[\"http://api.drand.sh\"],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}"; };
        const Beacon b4 = parse_beacon(cfile("default", DEF_H, DEF_K, 30, 1595431050LL, "pedersen-bls-chained")), b5 = parse_beacon(cfile("evmnet", EVM_H, EVM_K, 3, 1727521075LL, "bls-bn254-unchained-on-g1"));
        line("the default chain's info (A.5's bytes)", !b4.ok && b4.why == "a chain's key is not 192 lower-case hex", b4.ok ? "taken" : b4.why);
        line("evmnet's info (A.5's bytes)", !b5.ok && b5.why == "a chain's key is not 192 lower-case hex", b5.ok ? "taken" : b5.why);
        const std::string dk = uh(DEF_K), ek = uh(EVM_K);
        line("the default chain's key at blst (48 B)", dk.size() == 48 && bls_why(dk, D, 42, S42) == 1, w(dk, 42, S42));
        line("evmnet's key at blst (128 B)", ek.size() == 128 && bls_why(ek, D, 42, S42) == 1, w(ek, 42, S42));
        line("a 96-byte signature (the default's form)", bls_why(K, D, 42, S42 + S42) == 6, w(K, 42, S42 + S42)); }
    { std::string s = S42; s[0] = (char) ((uint8_t) s[0] & 0x7f); const int y = bls_why(K, D, 42, s);
      line("the compression flag cleared", y == 7, std::to_string(y) + " (" + bls_why_name(y) + ")"); }
    { const std::string s = uh("9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaaf");   // x = 4 + p: not reduced
      const int y = bls_why(K, D, 42, s); line("x not reduced (4 + p)", y == 7 || y == 10, std::to_string(y) + " (" + bls_why_name(y) + ")"); }
    { std::string inf(48, '\0'); inf[0] = (char) 0xc0; line("infinity as the signature", bls_why(K, D, 42, inf) == 8, w(K, 42, inf)); }
    { std::string inf(96, '\0'); inf[0] = (char) 0xc0; line("infinity as the key", bls_why(inf, D, 42, S42) == 3, w(inf, 42, S42)); }
    line("47 bytes", bls_why(K, D, 42, S42.substr(0, 47)) == 6, w(K, 42, S42.substr(0, 47)));
    line("49 bytes", bls_why(K, D, 42, S42 + std::string(1, '\0')) == 6, w(K, 42, S42 + std::string(1, '\0')));
    {   // hash_or_encode false (encode_to_curve): does not verify, so `true` is hash_to_curve (A.2's NOT VERIFIED settled by the vector)
        blst_p2_affine pk; blst_p1_affine sg; blst_p2_uncompress(&pk, (const byte *) K.data()); blst_p1_uncompress(&sg, (const byte *) S42.data());
        std::string m(8, '\0'); m[7] = 42; const std::string h = sha256(m);
        const BLST_ERROR e = blst_core_verify_pk_in_g2(&pk, &sg, false, (const byte *) h.data(), 32, (const byte *) D.data(), D.size(), nullptr, 0);
        line("encode_to_curve in place of hash", e != BLST_SUCCESS, "BLST_ERROR " + std::to_string((int) e)); }
    {   // through the beacon file and verify_round, as head-serve and draw-verify read it; and mt-wit's cfg_of takes the chain with blst
        const std::string bf = std::string("{\"v\":2,\"chains\":[{\"name\":\"quicknet\",\"hash\":\"52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971\",\"key\":\"") + hex(K)
            + "\",\"period\":3,\"genesis\":1692803367,\"scheme\":\"bls-unchained-g1-rfc9380\",\"dst\":\"" + D + "\",\"from_t\":0,\"until_t\":0}],\"relays\":[\"http://api.drand.sh\"],\"k\":30,\"grid\":10,\"v_wide\":100,\"stall_s\":600,\"window_s\":7200}";
        const Beacon b = parse_beacon(bf); const mtwit::Cfg cf = mtwit::cfg_of(true, bf, false);
        line("the beacon file and verify_round", b.ok && verify_round(&b, 42, S42) == V_OK && verify_round(&b, 41, S42) == V_BAD && cf.on,
             std::string(b.ok ? "parsed" : "NOT parsed: " + b.why) + "; 42 " + std::to_string((int) verify_round(&b, 42, S42)) + ", 41 " + std::to_string((int) verify_round(&b, 41, S42)) + "; cfg_of " + (cf.on ? "on" : "off: " + cf.why)); }
    line("the selftest of mt-draw.h with blst", mtdraw::selftest().empty(), mtdraw::selftest().empty() ? "ok" : mtdraw::selftest());
    printf("SX5 %s: %d WRONG (round 830: the default chain's and evmnet's exact /info bytes refused above, hs-o3-design A.5; nothing of SX5 left out)\n", bad ? "FAILS" : "holds", bad);
    return bad ? 1 : 0;
}
