#!/bin/bash
# tests owed row 344 (round 986; directory-spec 5a, DIR-I157): mt-node v9.8zj built on Linux (WSL's Ubuntu, g++) from the
# sources of its own commit b06eca16 (a tar on stdin: the tree may have moved on since), into a folder of its own, then
# test_suspend_linux.py on that binary. The build is experiments/r940-linux-build.sh's (nice 19, the compiler's whole output
# kept, the binary's SHA-256, its --selftest), with tools/ledger/*.h added (v9.8zj reads dn-econ.h: results/r993's list).
# Nothing is deleted: each run builds in a new folder BUILD-HHMMSS under OUT; OUT must be on Linux's own disk (not /mnt/).
# From the tree's root on Windows (PowerShell or cmd; wsl.exe runs the script file, no shell line between; USER a Linux
# user, THE-TREE this tree's place under /mnt/c):
#   cmd /c "git archive b06eca16 tools/mt-link tools/crypto tools/mt-block/*.h tools/mt-dir/*.h tools/obs/*.h tools/ledger/*.h | wsl -d Ubuntu-24.04 -u USER bash /mnt/c/THE-TREE/tools/mt-link/test/run_suspend_wsl.sh /home/USER/t6-suspend"
# Then OUT holds linux-build.txt, linux-selftest.txt, test.txt (the test's whole output: its last line ALL PASS or "== X of Y")
# and suspend-HHMMSS/ (every node's log, the fakes' gdbus.log). DN_NO_BUILD=1 takes OUT/mt-node-v98zj-linux as it is.
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:?usage: run_suspend_wsl.sh OUT (the sources as a tar on stdin)}"
case "$OUT" in /mnt/*) echo "OUT must be on Linux's own disk, not under /mnt/ (the Windows tree)"; exit 2;; esac
mkdir -p "$OUT" || exit 2
BIN="$OUT/mt-node-v98zj-linux"
if [ "${DN_NO_BUILD:-}" != 1 ]; then
  T="$OUT/build-$(date +%H%M%S)"; mkdir -p "$T/src" || exit 2
  tar -x -C "$T/src" || { echo "the sources' tar not read from stdin"; exit 2; }
  cd "$T/src" || exit 2
  [ -f tools/mt-link/mt-node.cpp ] || { echo "no tools/mt-link/mt-node.cpp in the tar"; exit 2; }
  grep -q 'mt-node v9.8zj (round 993' tools/mt-link/mt-node.cpp || { echo "the tar's mt-node.cpp is not v9.8zj (give commit b06eca16)"; exit 2; }
  {
    echo "== $(date '+%Y-%m-%d %H:%M:%S') $(g++ --version | head -1); $(uname -sr)"
    echo "sources: commit b06eca16's tar; mt-node.cpp $(sha256sum tools/mt-link/mt-node.cpp | cut -c1-16).."
    srcs="tools/mt-link/lz4.c tools/crypto/monocypher/monocypher.c $(ls tools/mt-link/zstd/lib/*/*.c)"
    n=0; for c in $srcs; do n=$((n+1)); nice -n 19 gcc -O2 -c -DZSTD_DISABLE_ASM -I tools/mt-link -I tools/mt-link/zstd/lib "$c" -o "$T/o$n.o" || { echo "C source failed: $c"; exit 1; }; done
    echo "C sources: $n objects"
    nice -n 19 g++ -O2 -std=c++17 -Wall -Wno-unused-variable -Wno-unused-function -I tools/mt-link -I tools/mt-link/zstd/lib tools/mt-link/mt-node.cpp "$T"/o*.o -o "$T/mt-node-linux" -lpthread > "$T/cxx.log" 2>&1
    rc=$?; echo "build exit $rc"; cp "$T/cxx.log" "$OUT/linux-cxx.log"
    echo "warnings by kind:"; grep -o "\[-W[a-z0-9=-]*\]" "$T/cxx.log" | sort | uniq -c
    echo "errors:"; grep -E "error" "$T/cxx.log" | head -30
    [ -x "$T/mt-node-linux" ] || exit 1
    sha256sum "$T/mt-node-linux" | cut -c1-64; ls -l "$T/mt-node-linux" | awk '{print $5" bytes"}'
  } > "$OUT/linux-build.txt" 2>&1
  [ -x "$T/mt-node-linux" ] || { cat "$OUT/linux-build.txt"; echo "no binary"; exit 1; }
  if [ -e "$BIN" ]; then mv "$BIN" "$BIN.before-$(date +%H%M%S)"; fi   # (an older build moved aside, never deleted)
  cp "$T/mt-node-linux" "$BIN" || exit 1
fi
[ -x "$BIN" ] || { echo "no binary at $BIN"; exit 1; }
"$BIN" --selftest > "$OUT/linux-selftest.txt" 2>&1; echo "selftest exit $?" >> "$OUT/linux-build.txt"
grep -q 'mt-node v9.8zj' "$OUT/linux-selftest.txt" || { echo "the binary's selftest does not say v9.8zj"; exit 3; }
echo "selftest: $(wc -l < "$OUT/linux-selftest.txt") lines, $(grep -c WRONG "$OUT/linux-selftest.txt") WRONG" >> "$OUT/linux-build.txt"
cat "$OUT/linux-build.txt"
# the test: no session bus, no system bus (each node is given a socket that is not there), a runtime folder of its own
unset DBUS_SESSION_BUS_ADDRESS DISPLAY WAYLAND_DISPLAY
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$OUT/no-system-bus" XDG_RUNTIME_DIR="$OUT/rt" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"
cd "$OUT" || exit 2
timeout -k 10 600 python3 -u "$HERE/test_suspend_linux.py" "$BIN" --out "$OUT" > "$OUT/test.txt" 2>&1; rc=$?
cat "$OUT/test.txt"; echo "test exit $rc"
exit $rc
