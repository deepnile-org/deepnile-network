// figures_check: the hidden exams' figures outside mt-block (tools\mt-block\mt-figures.h; docs\block-layer-spec.md 8o; HS-O3's piece HS3.2,
// round 614). No model, no network, no card.
//   figures_check selftest           mt-figures.h's own checks; exit 0 when all hold
//   figures_check sx39 SEED_FILE     SX39: the trigram identifier on held-out seed turns of every seed language (decoy.h's decoy_turn, 1,000 a
//                                    language), on 1,000 turns a language the seed lacks (Turkish, French, Spanish, German, Japanese: the
//                                    sentences below, written for this test, combined two or three at a time) and on short turns: D_MAX set
//                                    as the largest of each seed language's 95th percentile of its own distance; every share printed
//   figures_check fit SEED           the stall fit on random records: one line a query ("q e d n k ub ok") after each record set's "r" lines,
//                                    for tools\integrity\exam_population.py --fitcheck to read again with its own estimator
//   figures_check sx30 SEED          SX30's pure half: the registry and the one marking rule under the design's sequence
// Built: cl /nologo /O2 /EHsc /std:c++17 /MD /W3 /utf-8 figures_check.cpp ..\..\crypto\monocypher\monocypher.c /Fe:figures_check.exe
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "../mt-figures.h"
#include "../decoy.h"

using namespace mtfig;

static const char * const FOREIGN[][14] = {
    { "tr", "Bu yıl yeni arabaların fiyatı ne kadar artacak", "Annem için iyi bir doktor arıyorum ama randevu bulamıyorum", "Kira sözleşmesini yenilemeden önce nelere dikkat etmeliyim",
      "Çocuklar için kış aşıları ne zaman yapılıyor", "Bankadaki faiz oranları geçen aya göre düştü mü", "Güneş panelleri evin elektrik faturasını gerçekten azaltır mı",
      "Belediye seçimlerinde kimin kazanacağını düşünüyorsun", "Şeker hastalığı için hangi yiyecekler daha güvenli", "Küçük bir işletme kredisi almak için hangi belgeler gerekiyor",
      "Dolar kuru neden bu kadar hızlı yükseliyor", "Yazın tatile gitmek için en uygun şehir hangisi", "İnternetten programlama öğrenmek mümkün mü", nullptr },
    { "fr", "Combien coûtera une voiture neuve cette année", "Je cherche un bon médecin pour ma mère mais je ne trouve pas de rendez-vous", "Que faut-il vérifier avant de renouveler le bail",
      "Quand faut-il faire les vaccins d'hiver des enfants", "Les taux d'intérêt de la banque ont-ils baissé depuis le mois dernier", "Les panneaux solaires réduisent-ils vraiment la facture d'électricité",
      "Qui va gagner les élections municipales à ton avis", "Quels aliments sont les plus sûrs pour le diabète", "Quels documents faut-il pour un prêt de petite entreprise",
      "Pourquoi le dollar monte-t-il si vite", "Quelle est la meilleure ville pour les vacances d'été", "Est-ce possible d'apprendre la programmation sur internet", nullptr },
    { "es", "Cuánto costará un coche nuevo este año", "Busco un buen médico para mi madre pero no encuentro cita", "Qué debo revisar antes de renovar el contrato de alquiler",
      "Cuándo se ponen las vacunas de invierno de los niños", "Han bajado los intereses del banco desde el mes pasado", "Los paneles solares reducen de verdad la factura de la luz",
      "Quién crees que ganará las elecciones municipales", "Qué alimentos son más seguros para la diabetes", "Qué documentos necesito para un préstamo de pequeña empresa",
      "Por qué sube tan rápido el dólar", "Cuál es la mejor ciudad para las vacaciones de verano", "Se puede aprender a programar por internet", nullptr },
    { "de", "Wie viel wird ein neues Auto in diesem Jahr kosten", "Ich suche einen guten Arzt für meine Mutter aber finde keinen Termin", "Worauf muss ich achten bevor ich den Mietvertrag verlängere",
      "Wann bekommen die Kinder die Winterimpfungen", "Sind die Zinsen der Bank seit dem letzten Monat gesunken", "Senken Solarzellen wirklich die Stromrechnung",
      "Wer wird deiner Meinung nach die Gemeindewahl gewinnen", "Welche Lebensmittel sind bei Diabetes sicherer", "Welche Unterlagen brauche ich für einen Kredit für ein kleines Geschäft",
      "Warum steigt der Dollar so schnell", "Welche Stadt ist am besten für den Sommerurlaub", "Kann man im Internet programmieren lernen", nullptr },
    { "ja", "今年の新車の値段はどのくらい上がりますか", "母のために良い医者を探していますが予約が取れません", "賃貸契約を更新する前に何を確認すべきですか",
      "子どもの冬の予防接種はいつ受けますか", "銀行の金利は先月より下がりましたか", "太陽光パネルは本当に電気代を減らしますか",
      "市長選挙では誰が勝つと思いますか", "糖尿病にはどんな食べ物が安全ですか", "小さな事業の融資にはどんな書類が必要ですか",
      "なぜドルはこんなに早く上がっているのですか", "夏休みに一番いい町はどこですか", "インターネットでプログラミングを学べますか", nullptr },
};

static std::string strip_slots(const std::string & t) {   // a template's {kind} and {num:A-B} out; [a|b] stays as its words
    std::string o; int depth = 0; for (char c : t) { if (c == '{') { depth++; o += ' '; continue; } if (c == '}') { if (depth) depth--; continue; } if (!depth) o += c; } return o;
}
static std::vector<Profile> seed_profiles(const DecoySeed & sd) {
    std::vector<Profile> ps;
    for (auto & lg : sd.langs) {
        std::vector<std::string> texts; for (auto & t : lg.templates) texts.push_back(strip_slots(t));
        for (auto & kv : lg.slots) for (auto & v : kv.second) texts.push_back(strip_slots(v.s));
        ps.push_back(make_profile(lg.id, texts));
    }
    return ps;
}
static double pct(std::vector<double> v, double q) { if (v.empty()) return 0; std::sort(v.begin(), v.end()); const size_t i = (size_t) std::floor(q * (double) (v.size() - 1)); return v[i]; }

static int sx39(const char * seed_file) {
    DecoySeed sd; std::string err; if (!sd.load(seed_file, err)) { printf("SX39: the seed: %s\n", err.c_str()); return 1; }
    const std::vector<Profile> ps = seed_profiles(sd); std::mt19937_64 g(39);
    std::map<std::string, std::vector<double>> own; std::map<std::string, int> right, total;
    std::map<std::string, std::vector<std::pair<std::string, double>>> seen;   // language -> (nearest, distance)
    for (auto & lg : sd.langs) {
        DecoySeed one; one.langs.push_back(lg);
        for (int i = 0; i < 1000; i++) {
            std::string t = decoy_turn(one, g); if (letters(t) < 20) continue;
            std::map<std::string, double> m; count_trigrams(t, m); const auto r = ranking(m);
            double bd = 2; std::string bl; for (auto & p : ps) { const double d = distance(p, r); if (d < bd) { bd = d; bl = p.lang; } }
            seen[lg.id].emplace_back(bl, bd); total[lg.id]++; if (bl == lg.id) own[lg.id].push_back(bd);
        }
    }
    double dmax = 0; for (auto & lg : sd.langs) dmax = (std::max)(dmax, pct(own[lg.id], 0.95));
    int wrong = 0;
    for (auto & lg : sd.langs) {
        int ok = 0; for (auto & x : seen[lg.id]) if (x.first == lg.id && x.second <= dmax) ok++;
        const double sh = total[lg.id] ? (double) ok / total[lg.id] : 0; if (sh < 0.95) wrong++;
        printf("SX39 seed language %s: %d of %d held-out turns taken as %s at D_MAX %.4f (%.1f%%) %s\n", lg.id.c_str(), ok, total[lg.id], lg.id.c_str(), dmax, 100 * sh, sh >= 0.95 ? "ok" : "WRONG");
    }
    for (auto & fl : FOREIGN) {
        std::vector<const char *> s; for (int i = 1; i < 14 && fl[i]; i++) s.push_back(fl[i]);
        int none = 0, n = 0; double dmin = 2;
        for (int i = 0; i < 1000; i++) {
            const int k = 2 + (int) (g() % 2); std::string t; for (int j = 0; j < k; j++) { t += (j ? " " : ""); t += s[g() % s.size()]; }
            double bd; const std::string id = identify(ps, t, dmax, &bd); n++; if (id == "none-seed") none++; dmin = (std::min)(dmin, bd);
        }
        const double sh = (double) none / n; if (sh < 0.95) wrong++;
        printf("SX39 a language the seed lacks, %s: %d of %d turns counted to none: not in the seed (%.1f%%; the nearest distance %.4f) %s\n", fl[0], none, n, 100 * sh, dmin, sh >= 0.95 ? "ok" : "WRONG");
    }
    int shorts = 0; const char * sh_t[] = { "ok", "hello there", "yes please now", "مرحبا", "what is it", "شكرا جزيلا" };
    for (const char * t : sh_t) if (identify(ps, t, dmax) == "none-short") shorts++;
    if (shorts != 6) wrong++;
    printf("SX39 short turns (under 20 letters): %d of 6 counted to none: short %s\n", shorts, shorts == 6 ? "ok" : "WRONG");
    printf("SX39: D_MAX %.4f (the release's, from this seed); %d WRONG\n", dmax, wrong);
    return wrong ? 1 : 0;
}

static int fit_cmd(uint64_t seed) {
    std::mt19937_64 g(seed); std::uniform_real_distribution<double> U01(0, 1); std::normal_distribution<double> N01(0, 1);
    for (int set = 0; set < 40; set++) {
        Pauses P; const int n = 20 + (int) (g() % 3000); const bool lt = set % 2 == 0; const double wf = set % 4 < 2 ? 0 : 0.25, phi = set % 8 < 4 ? 0 : 0.5;
        for (int i = 0; i < n; i++) {
            double T = lt ? 5.0 / (1 - U01(g)) : 30.0 * std::exp(N01(g)); int e = E_OP;
            if (U01(g) < wf) { if (U01(g) < phi) { T = 600; e = E_CLOSE600; } else e = E_CLOSE; }
            if (T >= 600 && e == E_OP) e = E_CLOSE600;
            P.add((std::min)(T, 600.0), e);
        }
        for (int e = 0; e < 3; e++) { printf("r %d %s", set, END_NAME[e]); for (int b = 0; b < PBINS; b++) printf(" %.17g", P.w[e][b]); printf("\n"); }
        for (int q = 0; q < 25; q++) {
            const double e = (double) (g() % 400) + U01(g), d = 1 + U01(g) * 90; const Fit f = stall_fit(P, e, d);
            printf("q %d %.17g %.17g %.17g %.17g %.17g %d\n", set, e, d, f.n, f.k, f.ub, f.ok ? 1 : 0);
        }
    }
    return 0;
}

static int sx30(uint64_t seed) {
    std::mt19937_64 g(seed); std::uniform_real_distribution<double> U01(0, 1); int wrong = 0;
    auto bad = [&](const std::string & w) { printf("SX30 WRONG: %s\n", w.c_str()); wrong++; };
    Registry R; const std::vector<double> real = { 40, 25, 10 };
    R.sync(0, real, g); if (R.active(0) != 3) bad("three decoy projects active at once");
    std::map<std::string, int> uses; std::map<int, int> rank_uses; std::set<double> targets; int retired_at_target = 0, replaced = 0;
    for (int i = 0; i < 3000; i++) {
        if (U01(g) >= 0.6) continue;   // 60% with a system text
        const std::string id = R.draw(0, U01(g)); if (id.empty()) { bad("no project to draw"); break; }
        int rank = 0; { std::vector<const Project *> act; for (auto & p : R.p) if (!p.retired && p.kind == 0) act.push_back(&p); for (size_t k = 0; k < act.size(); k++) if (act[k]->id == id) rank = (int) k; }
        rank_uses[rank]++; Project * p = R.find(id); targets.insert(p->target);
        R.use(id); if (R.find(id)->retired) { retired_at_target++; R.sync(0, real, g); replaced++; }
    }
    const double tot = rank_uses[0] + rank_uses[1] + rank_uses[2];
    printf("SX30 the decoy projects' uses by rank: %d, %d, %d (shares %.3f, %.3f, %.3f; the real ones' 0.533, 0.333, 0.133); %d retired at their targets and replaced; targets drawn: ",
           rank_uses[0], rank_uses[1], rank_uses[2], rank_uses[0] / tot, rank_uses[1] / tot, rank_uses[2] / tot, retired_at_target);
    for (double t : targets) printf("%.0f ", t); printf("\n");
    if (std::fabs(rank_uses[0] / tot - 40.0 / 75) > 0.03 || std::fabs(rank_uses[2] / tot - 10.0 / 75) > 0.03) bad("the uses' shares off the real ones'");
    for (double t : targets) if (t != 40 && t != 25 && t != 10) bad("a target outside {40, 25, 10}");
    if (R.active(0) != 3) bad("three active after the replacements");
    // the marks, each with carriers: two parked, one resume-pending, one PENDING plan with pieces kept (nothing sent), one running of another project
    const char * marks[] = { "a second reading", "a FAIL", "a close for the host", "a stall (his turn cutting its prompt; its unjudged block VOID)", "a prompt cut by his close" };
    std::set<std::string> ever_closed;
    for (const char * m : marks) {
        const std::string id = R.draw(0, U01(g)); std::string other; for (auto & p : R.p) if (!p.retired && p.kind == 0 && p.id != id) { other = p.id; break; }
        std::vector<Carrier> C = { { "carrier", id, "", 3, true }, { "parked1", id, "", 1, true }, { "parked2", id, "", 1, true }, { "pending-resume", id, "", 2, true },
                                   { "plan", id, "", 0, false }, { "elsewhere", other, "", 3, true } };
        const MarkOut o = mark_all(R, C, id);
        const bool ok = o.closed.size() == 4 && o.redrawn.size() == 1 && C[4].project.empty() && C[5].state == 3 && R.find(id)->retired;
        bool again = false; for (int k = 0; k < 200; k++) if (R.draw(0, U01(g)) == id) again = true;
        printf("SX30 at %s: %zu carriers closed (the stalled or marked one, two parked, one resume-pending), %zu plan drawn again without it, the other project's decoy running; retired, drawn again %s: %s\n",
               m, o.closed.size(), o.redrawn.size(), again ? "yes" : "never", ok && !again ? "ok" : "WRONG");
        if (!ok || again) bad(m);
        R.sync(0, real, g);
    }
    // his turn mid-JOINING with a block joined: a JOINING end sends no row and marks nothing
    { const std::string id = R.draw(0, U01(g)); const int before = R.active(0); printf("SX30 a JOINING end: nothing marked, the project kept: %s\n", R.find(id) && !R.find(id)->retired && R.active(0) == before ? "ok" : "WRONG"); }
    // one real project going quiet for 30 days: two active
    R.sync(0, { 40, 25 }, g);
    const int act = R.active(0);
    printf("SX30 one real project quiet for 30 days: %d decoy projects active (the third retired unmarked): %s\n", act, act == 2 ? "ok" : "WRONG"); if (act != 2) wrong++;
    printf("SX30 (pure half): %d WRONG\n", wrong);
    return wrong ? 1 : 0;
}

int main(int argc, char ** argv) {
    if (argc < 2) { fprintf(stderr, "figures_check selftest | sx39 SEED_FILE | fit SEED | sx30 SEED\n"); return 2; }
    const std::string c = argv[1];
    if (c == "selftest") { const std::string w = selftest(); printf("figures_check selftest (mt-figures.h, block-layer-spec 8o): %s\n", w.empty() ? "ok" : ("WRONG: " + w).c_str()); return w.empty() ? 0 : 1; }
    if (c == "sx39" && argc >= 3) return sx39(argv[2]);
    if (c == "fit" && argc >= 3) return fit_cmd(strtoull(argv[2], nullptr, 10));
    if (c == "sx30" && argc >= 3) return sx30(strtoull(argv[2], nullptr, 10));
    fprintf(stderr, "figures_check: unknown command\n"); return 2;
}
