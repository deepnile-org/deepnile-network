// The hidden exams' generator on its own, for its test (tools\integrity\test_decoy.py, X5): N turns from the seed file
//   decoy_gen SEEDFILE N RNGSEED      -> one turn a line, "lang<TAB>turn", UTF-8
//   decoy_gen SEEDFILE space         -> each language's space of turns, "lang<TAB>log10" (round 281b)
//   decoy_gen SEEDFILE shaped N RNGSEED TARGET_WORDS [lang=count ...] [none=count]
//                                    -> round 616 (block-layer-spec 8o): shaped turns, "lang<TAB>words<TAB>turn" (decoy-shape.h)
// Build: cl /nologo /O2 /EHsc /std:c++17 /utf-8 tools\integrity\decoy_gen_main.cpp /Fe:tools\integrity\out\decoy_gen.exe
#include <algorithm>
#include "../mt-block/decoy.h"
#include "../mt-block/decoy-shape.h"   // round 616 (block-layer-spec 8o): the shaped turn
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
int main(int argc, char ** argv) {
    if (argc < 3) { fprintf(stderr, "decoy_gen SEEDFILE N RNGSEED | decoy_gen SEEDFILE space\n"); return 2; }
    DecoySeed sd; std::string err;
    if (!sd.load(argv[1], err)) { fprintf(stderr, "the seed file: %s\n", err.c_str()); return 1; }
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);   // the bytes as they are (UTF-8), no CR added
#endif
    if (std::string(argv[2]) == "space") { for (auto & l : sd.langs) printf("%s\t%.2f\n", l.id.c_str(), decoy_space_log10(l)); return 0; }
    if (std::string(argv[2]) == "shaped") {   // round 616 (block-layer-spec 8o): decoy_gen SEEDFILE shaped N RNGSEED TARGET_WORDS [lang=count ...] [none=count]
        if (argc < 6) { fprintf(stderr, "decoy_gen SEEDFILE shaped N RNGSEED TARGET_WORDS [lang=count ...] [none=count]\n"); return 2; }
        DecoyShape sh; sh.target = atof(argv[5]);
        for (int i = 6; i < argc; i++) { const std::string a = argv[i]; const size_t e = a.find('='); if (e == std::string::npos) continue; const double c = atof(a.c_str() + e + 1); if (a.compare(0, e, "none") == 0) sh.none_seed = c; else sh.lang[a.substr(0, e)] = c; }
        auto words = [](const std::string & t) { double n = 0; bool in = false; for (char c : t) { const bool sp = c == ' ' || c == '\t' || c == '\n'; if (!sp && !in) n++; in = !sp; } return n; };
        const long n = atol(argv[3]); std::mt19937_64 g((unsigned long long) strtoull(argv[4], nullptr, 10));
        for (long i = 0; i < n; i++) { std::string lang; const std::string t = decoy_turn_shaped(sd, g, sh, words, &lang); printf("%s\t%.0f\t%s\n", lang.c_str(), words(t), t.c_str()); }
        return 0;
    }
    if (argc < 4) { fprintf(stderr, "decoy_gen SEEDFILE N RNGSEED\n"); return 2; }
    const long n = atol(argv[2]); std::mt19937_64 g((unsigned long long) strtoull(argv[3], nullptr, 10));
    for (long i = 0; i < n; i++) { std::string lang; const std::string t = decoy_turn(sd, g, &lang); printf("%s\t%s\n", lang.c_str(), t.c_str()); }
    return 0;
}
