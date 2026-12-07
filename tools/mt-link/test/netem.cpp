// a small UDP path emulator for testing mt-link: A <-> :41201 ... :41202 <-> B (127.0.0.1:41101 / :41102)
// netem LOSS DELAY_S JITTER_S BW_BYTES_PER_S QUEUE_S
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <poll.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <queue>
#include <random>
#include <string>
#include <vector>
struct P { double t; unsigned long long k; int out; std::string d; sockaddr_in to; bool operator<(const P & o) const { return t > o.t || (t == o.t && k > o.k); } };
static double now() { return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
int main(int c, char ** v) {
    double loss = atof(v[1]), delay = atof(v[2]), jit = atof(v[3]), bw = atof(v[4]), qmax = c > 5 ? atof(v[5]) : 0.08; bool dropAB = c > 6 && std::string(v[6]) == "AtoB";
    int s[2]; int ports[2] = {41201, 41202}; sockaddr_in dst[2];
    for (int i = 0; i < 2; i++) {
        s[i] = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(ports[i]); a.sin_addr.s_addr = htonl(0x7f000001);
        bind(s[i], (sockaddr *) &a, sizeof a); int big = 8 << 20; setsockopt(s[i], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    }
    dst[0] = sockaddr_in{}; dst[0].sin_family = AF_INET; dst[0].sin_port = htons(41102); dst[0].sin_addr.s_addr = htonl(0x7f000001);   // from A (sock0) goes to B via sock1
    dst[1] = sockaddr_in{}; dst[1].sin_family = AF_INET; dst[1].sin_port = htons(41101); dst[1].sin_addr.s_addr = htonl(0x7f000001);
    std::priority_queue<P> q; std::mt19937 g(1); std::uniform_real_distribution<double> U(0, 1);
    double freeAt[2] = {0, 0}; unsigned long long k = 0; char buf[65536];
    for (;;) {
        double t = now(); int to = 1;
        if (!q.empty()) { double w = q.top().t - t; to = w <= 0 ? 0 : (int) (w * 1000); if (to > 1) to = 1; }
        pollfd pf[2] = {{s[0], POLLIN, 0}, {s[1], POLLIN, 0}}; poll(pf, 2, to);
        for (int i = 0; i < 2; i++) if (pf[i].revents & POLLIN) for (;;) {
            sockaddr_in f{}; socklen_t fl = sizeof f; int r = recvfrom(s[i], buf, sizeof buf, MSG_DONTWAIT, (sockaddr *) &f, &fl);
            if (r <= 0) break;
            if (U(g) < loss) continue;
            if (dropAB && i == 0) continue;
            double tt = now(), rel = tt + delay + U(g) * jit;
            if (bw > 0) { double st = freeAt[i] > tt ? freeAt[i] : tt; if (st - tt > qmax) continue; freeAt[i] = st + r / bw; if (freeAt[i] + delay > rel) rel = freeAt[i] + delay; }
            q.push(P{rel, k++, 1 - i, std::string(buf, r), dst[i]});
        }
        t = now();
        while (!q.empty() && q.top().t <= t) { const P & p = q.top(); sendto(s[p.out], p.d.data(), p.d.size(), 0, (const sockaddr *) &p.to, sizeof p.to); q.pop(); }
    }
}
