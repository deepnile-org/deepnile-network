#!/bin/bash
# test_keyring.sh: link-security-spec 9e's cases on Linux (round 377): the key file's form 'S', read and sealed by
# tools/mt-block/mt-id.h with the system's own libsecret, against fake_secret_service.py (the test's own Secret Service)
# on a private session bus. Nothing is downloaded; no keyring of the user's is touched (the bus is the test's own).
#   bash tools/mt-block/test/test_keyring.sh OUT [RUNS]     (OUT a folder outside the Windows tree; RUNS: KR1-KR8, KR10 again)
# KR1 sealed and read back, the file 38 bytes, mode 0600, holding neither the seed nor its hex (SEC-I3), the plain form of
#     the same seed giving the same key; KR2 a locked item refused, the service asked no Unlock (SEC-I4), and KR2b the
#     owner's program's keyring_unlock asks one Unlock, after which the read finds the key; KR3 the item
#     removed; KR4 a bus with no provider; KR5 no session bus; KR6 no libsecret (DN_TEST_SECRET_LIB); KR7 another secret
#     given back: the seal refused, nothing written, the item cleared (SEC-I5); KR8 the other systems' forms, damaged
#     'S' files; KR9 mt-id.h's libsecret declarations against libsecret's headers; KR10 mt-node --protect-keys and
#     --show-keys on the sealed file.
# Round P93 (9e's "a keyring that never answers", SEC-I8): KR11 the service owns the name and answers nothing: the read,
#     the seal and the unlock each end within 8 s; KR12 a session bus that never answers its connection: the same; KR13
#     the store's dialog completed after 12 s, the service answering meanwhile: the seal waits and succeeds, with the
#     searches asked meanwhile; KR14 the service hung 3 s into that dialog: the seal ends within 15 s, no file; KR15 the
#     unlock of an open item: one search, no Unlock; KR16 (SEC-I9) KR12's bus, fifty reads in one process: the first at
#     5 s, the others at once ("an earlier call to it has no answer yet"), the process's threads not growing.
set -u
T="$(cd "$(dirname "$0")" && pwd)"; B="$(cd "$T/.." && pwd)"; L="$(cd "$T/../../mt-link" && pwd)"
OUT="${1:?test_keyring.sh OUT [RUNS]}"; RUNS="${2:-1}"
if [ -z "${KR_INNER:-}" ]; then   # the whole run on a private session bus of its own
  mkdir -p "$OUT" || exit 2
  KR_INNER=1 exec dbus-run-session -- bash "$0" "$OUT" "$RUNS"
fi
cd "$OUT" || exit 2
PASS=0; FAIL=0
check() { if [ "$2" = 1 ]; then PASS=$((PASS + 1)); echo "PASS $1 $3"; else FAIL=$((FAIL + 1)); echo "FAIL $1 $3"; fi; }

# ---- builds (each once)
if [ ! -x ./keyring_check ]; then
  gcc -c -O1 "$L/../crypto/monocypher/monocypher.c" -o monocypher.o || exit 3
  g++ -std=c++17 -O1 -Wall -Wextra -I"$B" "$T/keyring_check.cpp" monocypher.o -pthread -o keyring_check 2> keyring_check.build.txt || { echo "keyring_check not built"; cat keyring_check.build.txt; exit 3; }
fi
W=$(grep -c 'warning:' keyring_check.build.txt)
check KR0 "$([ "$W" = 0 ] && echo 1 || echo 0)" "mt-id.h builds with -Wall -Wextra and no warning ($W)"
if g++ -std=c++17 -I"$B" $(pkg-config --cflags libsecret-1) "$T/keyring_abi.cpp" monocypher.o $(pkg-config --libs libsecret-1) -o keyring_abi 2> keyring_abi.build.txt && ./keyring_abi > kr9.txt; then
  check KR9 1 "$(cat kr9.txt)"
else check KR9 0 "the declarations differ: $(grep -m3 'error' keyring_abi.build.txt | tr '\n' ' ')"; fi
NODE=""
if [ ! -x ./mt-node ]; then
  mkdir -p node-obj
  for f in "$L/lz4.c" "$L"/zstd/lib/*/*.c; do gcc -c -O1 -DZSTD_DISABLE_ASM -I"$L/zstd/lib" "$f" -o "node-obj/$(basename "$f" .c).o" || break; done
  g++ -std=c++17 -O1 -I"$L" -I"$L/zstd/lib" "$L/mt-node.cpp" node-obj/*.o monocypher.o -pthread -o mt-node 2> mt-node.build.txt || echo "mt-node not built on this system: KR10 owed"
fi
[ -x ./mt-node ] && NODE=./mt-node

# ---- the fake service
SVCPID=""
svc_start() {   # MODE: plain | locked | wrong | hang [PROMPT_S [HANG_AFTER]] (P93)
  svc_stop
  FAKE_SECRET_STORE="$OUT/store.json" FAKE_SECRET_LOG="$OUT/svc.log" FAKE_SECRET_LOCKED=$([ "$1" = locked ] && echo 1 || echo 0) \
    FAKE_SECRET_WRONG=$([ "$1" = wrong ] && echo 1 || echo 0) FAKE_SECRET_HANG=$([ "$1" = hang ] && echo 1 || echo 0) \
    FAKE_SECRET_PROMPT_S="${2:-0}" FAKE_SECRET_HANG_AFTER="${3:-0}" python3 "$T/fake_secret_service.py" 2>> "$OUT/svc.err" &
  SVCPID=$!
  for i in $(seq 50); do
    dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -q 'boolean true' && return 0
    sleep 0.1
  done
  echo "the fake service did not start"; return 1
}
svc_stop() { if [ -n "$SVCPID" ]; then kill "$SVCPID" 2>/dev/null; wait "$SVCPID" 2>/dev/null; SVCPID=""; fi
  for i in $(seq 30); do dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -q 'boolean true' || return 0; sleep 0.1; done; }
items() { python3 -c "import json,os; p='$OUT/store.json'; print(len(json.load(open(p))) if os.path.exists(p) else 0)"; }
logmark() { wc -l < "$OUT/svc.log" 2>/dev/null || echo 0; }
since() { tail -n +"$(( $1 + 1 ))" "$OUT/svc.log" 2>/dev/null; }
now_ms() { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; }   # the boot clock: no jump when WSL sets the wall clock
KC() { timeout 90 ./keyring_check "$@"; }   # P93: a case that would wait for ever ends at 90 s, and fails its time

for run in $(seq "$RUNS"); do
  D="run$run"; rm -rf "$D"; mkdir -p "$D"; rm -f "$OUT/store.json"
  SEED=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  # KR1
  svc_start plain || exit 4
  r=$(./keyring_check seal "$D/k1" "$SEED"); P1=${r#sealed }
  rr=$(./keyring_check read "$D/k1")
  ./keyring_check form "$D/k1plain" "$SEED" > "$D/plain.txt"; PP=$(sed 's/^plain //' "$D/plain.txt")
  SZ=$(stat -c %s "$D/k1" 2>/dev/null); MO=$(stat -c %a "$D/k1" 2>/dev/null); HD=$(head -c 5 "$D/k1" 2>/dev/null)
  CLEAR=$(python3 -c "import sys; b=open('$D/k1','rb').read(); s=bytes.fromhex('$SEED'); print(int(s in b or '$SEED'.encode() in b))")
  ok=0; [ "${r%% *}" = sealed ] && [ "$rr" = "key $P1" ] && [ "$PP" = "$P1" ] && [ "$SZ" = 38 ] && [ "$MO" = 600 ] && [ "$HD" = DNK1S ] && [ "$CLEAR" = 0 ] && [ "$(items)" = 1 ] && ok=1
  check KR1 $ok "(run $run: $r; read: $rr; the plain form's key ${PP:0:16}..; 38 bytes? $SZ, mode $MO, head $HD, seed in clear $CLEAR, items $(items))"
  # KR2
  svc_start locked || exit 4; m=$(logmark)
  rr=$(./keyring_check read "$D/k1")
  U=$(since "$m" | grep -c -E '^(Unlock|Prompt)')
  ok=0; echo "$rr" | grep -q 'in a locked keyring (DNK1S)' && [ "$U" = 0 ] && ok=1
  check KR2 $ok "(run $run: $rr; Unlock or Prompt asked: $U)"
  # KR2b: the owner's program unlocks (keyring_unlock), once; then a child's read finds the key
  m=$(logmark); ru=$(./keyring_check unlock "$D/k1"); rr=$(./keyring_check read "$D/k1"); U=$(since "$m" | grep -c '^Unlock')
  ok=0; [ "$ru" = unlocked ] && [ "$rr" = "key $P1" ] && [ "$U" = 1 ] && ok=1
  check KR2b $ok "(run $run: $ru; then $rr; Unlock asked $U time(s))"
  # KR3
  svc_stop; python3 -c "import json; p='$OUT/store.json'; d=json.load(open(p)); d.clear(); json.dump(d, open(p,'w'))"
  svc_start plain || exit 4
  rr=$(./keyring_check read "$D/k1")
  ok=0; echo "$rr" | grep -q 'names a key the keyring does not hold (DNK1S' && ok=1
  check KR3 $ok "(run $run: $rr)"
  # KR4: the bus, no provider
  svc_stop
  rr=$(./keyring_check read "$D/k1"); rs=$(./keyring_check seal "$D/k4"); e=$?
  ok=0; echo "$rr" | grep -q 'which does not answer here (' && [ $e = 3 ] && [ "${rs%% *}" = nokeyring ] && [ ! -e "$D/k4" ] && ok=1
  check KR4 $ok "(run $run: read: $rr; seal exit $e: $rs; file written: $([ -e "$D/k4" ] && echo yes || echo no))"
  # KR5: no session bus at all
  mkdir -p "$D/noxdg"
  rr=$(env -u DBUS_SESSION_BUS_ADDRESS -u DISPLAY -u WAYLAND_DISPLAY XDG_RUNTIME_DIR="$OUT/$D/noxdg" ./keyring_check read "$D/k1")
  rs=$(env -u DBUS_SESSION_BUS_ADDRESS -u DISPLAY -u WAYLAND_DISPLAY XDG_RUNTIME_DIR="$OUT/$D/noxdg" ./keyring_check seal "$D/k5"); e=$?
  ok=0; echo "$rr" | grep -q 'which does not answer here (' && [ $e = 3 ] && [ ! -e "$D/k5" ] && ok=1
  check KR5 $ok "(run $run: read: $rr; seal exit $e: $rs)"
  # KR6: no libsecret
  rr=$(DN_TEST_SECRET_LIB=/nonexistent/libsecret-1.so.0 ./keyring_check read "$D/k1")
  rs=$(DN_TEST_SECRET_LIB=/nonexistent/libsecret-1.so.0 ./keyring_check seal "$D/k6"); e=$?
  ok=0; echo "$rr" | grep -q 'and libsecret is not on this system' && [ $e = 3 ] && [ ! -e "$D/k6" ] && ok=1
  check KR6 $ok "(run $run: read: $rr; seal exit $e: $rs)"
  # KR7: another secret given back
  svc_start wrong || exit 4; n0=$(items); m=$(logmark)
  rs=$(./keyring_check seal "$D/k7"); e=$?; n1=$(items); DL=$(since "$m" | grep -c '^Delete')
  ok=0; [ $e = 4 ] && echo "$rs" | grep -q 'did not give the key back as stored (another secret): its item cleared' && [ ! -e "$D/k7" ] && [ "$n1" = "$n0" ] && ok=1
  check KR7 $ok "(run $run: exit $e: $rs; items before $n0, after $n1; deleted $DL)"
  # KR8: the other systems' forms and damaged 'S'
  printf 'DNK1D%0200d' 0 > "$D/k8d"; printf 'DNK1K%s\n' "${SEED:0:32}" > "$D/k8k"; printf 'DNK1S%s\n' "${SEED:0:31}" > "$D/k8s"
  printf 'DNK1S%s\n' "$(echo "${SEED:0:32}" | tr a-f A-F)" > "$D/k8u"; printf 'DNK1S%s\n\n' "${SEED:0:32}" > "$D/k8n"
  a=$(./keyring_check read "$D/k8d"); b=$(./keyring_check read "$D/k8k"); c=$(./keyring_check read "$D/k8s"); d=$(./keyring_check read "$D/k8u"); f=$(./keyring_check read "$D/k8n")
  ok=0; echo "$a" | grep -q 'protected for Windows (DNK1)' && echo "$b" | grep -q 'protected for macOS (DNK1K)' && echo "$c" | grep -q 'damaged (DNK1S' && echo "$d" | grep -q 'damaged (DNK1S' && echo "$f" | grep -q 'damaged (DNK1S' && ok=1
  check KR8 $ok "(run $run: 'D': ${a:0:90}; 'K': ${b:0:90}; 31 hex: ${c:0:80}; capitals: ${d:0:60}; two newlines: ${f:0:60})"
  # KR11 (P93): the service owns the name and answers nothing (SEC-I8: 5 s with no dialog)
  svc_start hang || exit 4
  t0=$(now_ms); rr=$(KC read "$D/k1"); t1=$(now_ms); rs=$(KC seal "$D/k11"); e=$?; t2=$(now_ms); ru=$(KC unlock "$D/k1"); t3=$(now_ms)
  ok=0; echo "$rr" | grep -q 'which does not answer here (no answer in 5 s)' && [ $((t1 - t0)) -lt 8000 ] && [ $e = 3 ] && echo "$rs" | grep -q '(no answer in 5 s)' \
    && [ ! -e "$D/k11" ] && [ $((t2 - t1)) -lt 8000 ] && echo "$ru" | grep -q 'which does not answer here (no answer in 5 s)' && [ $((t3 - t2)) -lt 8000 ] && ok=1
  check KR11 $ok "(run $run: read in $((t1 - t0)) ms: ${rr:0:130}; seal in $((t2 - t1)) ms, exit $e: ${rs:0:90}; unlock in $((t3 - t2)) ms: ${ru:0:130})"
  svc_stop
  # KR12 (P93): a session bus that takes the connection and never answers (a socket of the test's own)
  rm -f "$OUT/silent.sock"
  python3 -c "import socket, sys, time; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(64); c = [s.accept()[0] for _ in range(64)]; time.sleep(3600)" "$OUT/silent.sock" &
  SIL=$!; for i in $(seq 50); do [ -S "$OUT/silent.sock" ] && break; sleep 0.1; done
  A="unix:path=$OUT/silent.sock"
  t0=$(now_ms); rr=$(DBUS_SESSION_BUS_ADDRESS="$A" KC read "$D/k1"); t1=$(now_ms); rs=$(DBUS_SESSION_BUS_ADDRESS="$A" KC seal "$D/k12"); e=$?; t2=$(now_ms)
  ru=$(DBUS_SESSION_BUS_ADDRESS="$A" KC unlock "$D/k1"); t3=$(now_ms)
  mo=$(DBUS_SESSION_BUS_ADDRESS="$A" KC many "$D/k1" 50)   # KR16 (SEC-I9): fifty reads in one process on the same bus
  kill "$SIL" 2>/dev/null; wait "$SIL" 2>/dev/null; rm -f "$OUT/silent.sock"
  ok=0; echo "$rr" | grep -q 'which does not answer here (no answer in 5 s)' && [ $((t1 - t0)) -lt 8000 ] && [ $e = 3 ] && echo "$rs" | grep -q '(no answer in 5 s)' \
    && [ ! -e "$D/k12" ] && [ $((t2 - t1)) -lt 8000 ] && echo "$ru" | grep -q 'which does not answer here (no answer in 5 s)' && [ $((t3 - t2)) -lt 8000 ] && ok=1
  check KR12 $ok "(run $run: read in $((t1 - t0)) ms: ${rr:0:130}; seal in $((t2 - t1)) ms, exit $e: ${rs:0:90}; unlock in $((t3 - t2)) ms: ${ru:0:130})"
  # KR16 (P93, SEC-I9): the first read ends at 5 s, the 49 others at once with the busy words, the threads not growing
  m1=$(echo "$mo" | sed -n 's/^call 1 \([0-9]*\) ms .*/\1/p'); w1=$(echo "$mo" | grep -c '^call 1 .*which does not answer here (no answer in 5 s)')
  slow=$(echo "$mo" | awk '$1 == "call" && $2 > 1 && $3 >= 300 { n++ } END { print n + 0 }')
  nb=$(echo "$mo" | grep '^call ' | grep -v '^call 1 ' | grep -c 'which does not answer here (an earlier call to it has no answer yet)')
  th2=$(echo "$mo" | sed -n 's/^threads after call 2: \([0-9]*\), .*/\1/p'); thn=$(echo "$mo" | sed -n 's/^threads after call 2: [0-9]*, after call 50: \([0-9]*\), .*/\1/p')
  thm=$(echo "$mo" | sed -n 's/.*, most \([0-9]*\)$/\1/p')
  ok=0; [ -n "$m1" ] && [ "$m1" -ge 4500 ] && [ "$m1" -lt 8000 ] && [ "$w1" = 1 ] && [ "$slow" = 0 ] && [ "$nb" = 49 ] && [ -n "$th2" ] && [ "$th2" = "$thn" ] && ok=1
  check KR16 $ok "(run $run: the first read in ${m1:-?} ms; later reads of 300 ms or more: $slow; busy answers $nb of 49; threads after read 2: ${th2:-?}, after read 50: ${thn:-?}, most ${thm:-?})"
  # KR13 (P93): the store's dialog completed after 12 s, the service answering meanwhile: waited for, sealed
  svc_start plain 12 || exit 4; m=$(logmark)
  t0=$(now_ms); rs=$(KC seal "$D/k13"); e=$?; t1=$(now_ms); rr=$(KC read "$D/k13")
  PR=$(since "$m" | grep -c '^Prompt /'); PG=$(since "$m" | grep -c "^SearchItems .*'00000000000000000000000000000000'")
  ok=0; [ $e = 0 ] && [ "${rs%% *}" = sealed ] && [ "$rr" = "key ${rs#sealed }" ] && [ $((t1 - t0)) -ge 12000 ] && [ $((t1 - t0)) -lt 20000 ] && [ "$PR" -ge 1 ] && [ "$PG" -ge 2 ] && ok=1
  check KR13 $ok "(run $run: seal in $((t1 - t0)) ms, exit $e: ${rs:0:90}; read: ${rr:0:90}; prompts $PR, searches meanwhile $PG)"
  # KR14 (P93): the service hung 3 s into that dialog: the seal ends within 15 s, no file
  svc_start plain 12 3 || exit 4
  t0=$(now_ms); rs=$(KC seal "$D/k14"); e=$?; t1=$(now_ms)
  ok=0; [ $e = 4 ] && echo "$rs" | grep -q 'did not store the key (no answer in 5 s while its dialog was open)' && [ ! -e "$D/k14" ] && [ $((t1 - t0)) -lt 15000 ] && ok=1
  check KR14 $ok "(run $run: seal in $((t1 - t0)) ms, exit $e: ${rs:0:120}; file written: $([ -e "$D/k14" ] && echo yes || echo no))"
  svc_stop
  # KR15 (P93): the unlock of an open item: one search, no Unlock
  svc_start plain || exit 4; KC seal "$D/k15" > /dev/null; m=$(logmark)
  ru=$(KC unlock "$D/k15"); U=$(since "$m" | grep -c '^Unlock'); SI=$(since "$m" | grep -c '^SearchItems')
  ok=0; [ "$ru" = unlocked ] && [ "$U" = 0 ] && [ "$SI" = 1 ] && ok=1
  check KR15 $ok "(run $run: $ru; Unlock asked $U, searches $SI)"
  # KR10: mt-node --protect-keys on Linux, then --show-keys on both files
  if [ -n "$NODE" ]; then
    svc_start plain || exit 4
    ./keyring_check form "$D/dev.key" "$SEED" > /dev/null
    pr=$($NODE --protect-keys "$D/dev.key" 2>&1); e=$?
    PL=$(ls "$D"/dev.key.plain-* 2>/dev/null | head -1)
    s1=$($NODE --device-key "$D/dev.key.keyring" --show-keys 2>&1); s2=$([ -n "$PL" ] && $NODE --device-key "$PL" --show-keys 2>&1)
    svc_stop; ./keyring_check form "$D/dev2.key" "$SEED" > /dev/null
    nk=$($NODE --protect-keys "$D/dev2.key" 2>&1); e2=$?
    ok=0; [ $e = 0 ] && [ -n "$PL" ] && [ ! -e "$D/dev.key" ] && [ "$(head -c 5 "$D/dev.key.keyring")" = DNK1S ] && [ -n "$s1" ] && [ "$s1" = "$s2" ] && echo "$s1" | grep -q "device key $P1" \
      && [ $e2 = 1 ] && echo "$nk" | grep -q 'no keyring answers on this system' && [ -e "$D/dev2.key" ] && ok=1
    check KR10 $ok "(run $run: exit $e: ${pr:0:120}; show-keys equal: $([ "$s1" = "$s2" ] && echo yes || echo no); with no keyring exit $e2: ${nk:0:110})"
  fi
done
svc_stop
echo "== $PASS of $((PASS + FAIL)) checks pass (out: $OUT; user $(id -un); libsecret $(pkg-config --modversion libsecret-1 2>/dev/null))"
[ "$FAIL" = 0 ] && echo "ALL PASS"
[ "$FAIL" = 0 ]
