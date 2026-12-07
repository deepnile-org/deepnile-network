// mtl3.h's checks alone (docs\link-security-spec.md section 8), before mt-node uses it
#include <cstdio>
#include "../mtl3.h"
int main() {
    std::string why;
    const bool ok = mtl3::selftest(why);
    printf("mtl3 selftest: %s%s\n", ok ? "ok (RFC 7748, RFC 8439, RFC 7693, Noise IK cacophony vector, replay window)" : "FAILED at ", ok ? "" : why.c_str());
    return ok ? 0 : 1;
}
