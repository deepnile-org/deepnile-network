// agg-sim: mt-agg.h's push-sum with masks over an in-memory network (docs\latency-observability-spec.md B4.1; plan 05's
// round 05.8, its test R3). Nothing leaves the process: no socket, no file.
//   agg-sim --selftest
//   agg-sim --devices N --rounds R --seed S [--deg D] [--leave FRACTION --leave-round R] [--double [--double-rounds R]] [--measure]
// prints one JSON line: the weighted means, the largest relative error of any device's estimate after R rounds, the mass
// kept (O-I4), the correlation of the devices' values with their first halves (O-I2's measure), the rounds until every
// device saw a doubled crash value (O-I1), the spoiled estimates, the frames refused, the devices that held back and
// those whose view held fewer than two (B4.4). --measure (R3g, B4.4's O-I2b per receiver) reads every frame of the
// first epoch as delivered: "exposed" counts a device's item whose three masks all reached the one neighbour its first
// weighted half went to (O-I2b says never), "min_split" the fewest distinct neighbours any device's masks of an item
// went to (2 at least), "masked" the (device, item) pairs that sent masks.
// Built by tools\obs\build-agg-sim.ps1 (MSVC, C++17): tools\obs\out\agg-sim.exe.
#include "mt-agg.h"
#include <cstdio>
#include <cstdlib>
#include <set>
#include <string>

int main(int argc, char ** argv) {
    agg::SimConf c; bool st = false, measure = false;
    for (int i = 1; i < argc; i++) {
        const std::string a = argv[i]; auto next = [&]() { return i + 1 < argc ? std::string(argv[++i]) : std::string(); };
        if (a == "--selftest") st = true;
        else if (a == "--devices") c.n = atoi(next().c_str()); else if (a == "--rounds") c.rounds = atoi(next().c_str()); else if (a == "--seed") c.seed = strtoull(next().c_str(), nullptr, 10);
        else if (a == "--deg") c.deg = atoi(next().c_str()); else if (a == "--leave") c.leave = atof(next().c_str()); else if (a == "--leave-round") c.leave_round = atoi(next().c_str());
        else if (a == "--double") c.doubled = true; else if (a == "--double-rounds") c.double_rounds = atoi(next().c_str());
        else if (a == "--measure") measure = true;
        else { fprintf(stderr, "unknown: %s\n", a.c_str()); return 2; }
    }
    if (st) {
        std::string why; const bool ok = agg::selftest(why);
        agg::SimConf s; s.n = 50; s.rounds = 40; s.seed = 7; const agg::SimOut o = agg::sim(s);
        printf("selftest: agg-sim AG %s%s (50 devices, 40 rounds: the largest error %.2e, the mass %.1e / %.1e, the correlation %.3f)\n", ok ? "ok" : "WRONG at ", ok ? "" : why.c_str(), o.max_rel_err, o.mass_err_w, o.mass_err_s, o.corr);
        return ok ? 0 : 1;
    }
    if (c.n < 2 || c.n > 100000 || c.rounds < 1 || c.rounds > 100000 || c.deg < 1 || c.leave < 0 || c.leave > 0.9) { fprintf(stderr, "out of range\n"); return 2; }
    // R3g (B4.4, O-I2b): per (sender, item) the masks each receiver got, and the receiver of the sender's first weighted half
    std::map<std::tuple<int, int, agg::IKey>, int> masks; std::map<std::pair<int, agg::IKey>, int> first_half; std::map<std::pair<int, agg::IKey>, std::set<int>> split;
    if (measure) c.on_deliver = [&](int from, int to, const std::string & b) {
        if (b.size() < agg::HDR + 5 || agg::get_u32(b.data() + agg::HDR) != 1) return;   // the first epoch's frames only
        const size_t n = (uint8_t) b[agg::HDR + 4]; if (b.size() != agg::HDR + 5 + n * agg::ITEM_B) return;
        for (size_t k = 0; k < n; k++) { const char * q = b.data() + agg::HDR + 5 + k * agg::ITEM_B;
            const agg::IKey key(agg::get_u32(q + 2), agg::get_u16(q)); const double w = agg::get_f64(q + 14);
            if (w == 0) { masks[std::make_tuple(from, to, key)]++; split[std::make_pair(from, key)].insert(to); }
            else first_half.emplace(std::make_pair(from, key), to); }
    };
    const agg::SimOut o = agg::sim(c);
    int exposed = 0, min_split = -1;
    for (auto & kv : split) { const int s = (int) kv.second.size(); if (min_split < 0 || s < min_split) min_split = s;
        auto fh = first_half.find(kv.first); if (fh == first_half.end()) continue;
        auto m = masks.find(std::make_tuple(kv.first.first, fh->second, kv.first.second)); if (m != masks.end() && m->second >= 3) exposed++; }
    printf("{\"devices\": %d, \"rounds\": %d, \"seed\": %llu, \"leave\": %.3f, \"leave_round\": %d, \"mean1\": %.9g, \"mean4\": %.9g, \"max_rel_err\": %.6g, \"mass_err_w\": %.3g, \"mass_err_s\": %.3g, \"corr\": %.6f, \"rounds_to_double\": %d, \"min_ratio\": %.6f, \"spoiled\": %d, \"bad\": %llu}\n",
           c.n, c.rounds, (unsigned long long) c.seed, c.leave, c.leave_round, o.mean1, o.mean4, o.max_rel_err, o.mass_err_w, o.mass_err_s, o.corr, o.rounds_to_double, o.min_ratio, o.spoiled, (unsigned long long) o.bad);
    if (measure) printf("{\"measure\": 1, \"exposed\": %d, \"min_split\": %d, \"masked\": %d, \"held_back\": %llu, \"small_view\": %d, \"max_rel_err\": %.6g, \"mass_err_w\": %.3g}\n",
                        exposed, min_split, (int) split.size(), (unsigned long long) o.held_back, o.small_view, o.max_rel_err, o.mass_err_w);   // the last line: test_agg.py's run() reads it
    return 0;
}
