#!/bin/bash
# test_keyring_real.sh (round 400; open item E.9 (c); link-security-spec 9e): the key file's form 'S' against a REAL Secret Service,
# gnome-keyring-daemon (installed in the lab's WSL with the founder's yes, decision 228), on a private session bus of its own with
# a home, a data folder and a runtime folder of its own: no keyring of the user's is touched. test_keyring.sh's cases that a real
# service can show (the fake's counts of Unlock and Prompt cannot be read from it):
# KRR0 the daemon owns org.freedesktop.secrets on the test's bus, its login collection made and unlocked by its password;
# KRR1 sealed and read back, the file 38 bytes, mode 0600, its head DNK1S, holding neither the seed nor its hex, the plain form
#      of the same seed giving the same key; KRR2 the collection locked (Secret.Service.Lock): the read refused "in a locked
#      keyring", within 10 s (no hang on a prompt); KRR2b the owner's own unlock (the daemon's --unlock with the password, as a
#      login does): the read finds the key again; KRR3 the item deleted (Secret.Item.Delete): the read says the keyring does not
#      hold the key; KRR10 mt-node --show-keys on the sealed file gives the same device key as the plain form.
#   bash tools/mt-block/test/test_keyring_real.sh OUT [RUNS]     (OUT a folder outside the Windows tree; run as a normal user)
set -u
T="$(cd "$(dirname "$0")" && pwd)"; B="$(cd "$T/.." && pwd)"; L="$(cd "$T/../../mt-link" && pwd)"
OUT="${1:?test_keyring_real.sh OUT [RUNS]}"; RUNS="${2:-1}"
command -v gnome-keyring-daemon >/dev/null || { echo "no gnome-keyring-daemon: not installed"; exit 5; }
if [ -z "${KRR_INNER:-}" ]; then   # the whole run on a private session bus, with its own home and runtime folder
  mkdir -p "$OUT/home" "$OUT/run" || exit 2; chmod 700 "$OUT/run"
  KRR_INNER=1 HOME="$OUT/home" XDG_DATA_HOME="$OUT/home/.local/share" XDG_RUNTIME_DIR="$OUT/run" XDG_CONFIG_HOME="$OUT/home/.config" \
    exec dbus-run-session -- bash "$0" "$OUT" "$RUNS"
fi
unset DISPLAY WAYLAND_DISPLAY
cd "$OUT" || exit 2
PASS=0; FAIL=0
check() { if [ "$2" = 1 ]; then PASS=$((PASS + 1)); echo "PASS $1 $3"; else FAIL=$((FAIL + 1)); echo "FAIL $1 $3"; fi; }
# ---- builds (each once), as test_keyring.sh's
if [ ! -x ./keyring_check ]; then
  gcc -c -O1 "$L/../crypto/monocypher/monocypher.c" -o monocypher.o || exit 3
  g++ -std=c++17 -O1 -Wall -Wextra -I"$B" "$T/keyring_check.cpp" monocypher.o -o keyring_check 2> keyring_check.build.txt || { echo "keyring_check not built"; exit 3; }
fi
if [ ! -x ./mt-node ]; then
  mkdir -p node-obj
  for f in "$L/lz4.c" "$L"/zstd/lib/*/*.c; do gcc -c -O1 -DZSTD_DISABLE_ASM -I"$L/zstd/lib" "$f" -o "node-obj/$(basename "$f" .c).o" || break; done
  g++ -std=c++17 -O1 -I"$L" -I"$L/zstd/lib" "$L/mt-node.cpp" node-obj/*.o monocypher.o -pthread -o mt-node 2> mt-node.build.txt || echo "mt-node not built on this system: KRR10 owed"
fi
# ---- the real service: gnome-keyring-daemon, its login collection made by a throwaway password (never printed)
PW=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
GKD=$(printf '%s' "$PW" | gnome-keyring-daemon --daemonize --components=secrets --unlock 2> gkd.err)
for i in $(seq 50); do
  dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -q 'boolean true' && break
  sleep 0.1
done
OWN=$(dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets 2>/dev/null | grep -c 'boolean true')
COLL=$(gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets --method org.freedesktop.Secret.Service.ReadAlias default 2>/dev/null | grep -o "/org/freedesktop/secrets/collection/[A-Za-z0-9_]*" | head -1)
LOCKED=$(gdbus call --session --dest org.freedesktop.secrets --object-path "${COLL:-/x}" --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Collection Locked 2>/dev/null)
ok=0; [ "$OWN" = 1 ] && [ -n "$COLL" ] && echo "$LOCKED" | grep -q 'false' && ok=1
check KRR0 $ok "(gnome-keyring-daemon $(gnome-keyring-daemon --version 2>/dev/null | head -1 | tr -d '\n'); owns org.freedesktop.secrets: $OWN; the default collection ${COLL:-none}, locked: $LOCKED)"
[ "$ok" = 1 ] || { echo "== $PASS of $((PASS + FAIL)) pass"; exit 1; }
lock() { gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets --method org.freedesktop.Secret.Service.Lock "['$COLL']" > /dev/null 2>&1; }
unlock_login() {   # the owner's login: a headless session has no prompter, so the password goes in as a login's PAM module gives it,
  # through gnome-keyring's own UnlockWithMasterPassword over a plain session, from one D-Bus connection (keyring_unlock_real.py;
  # run 1 of round 400: the daemon's --unlock from a second process asks its GUI prompter; run 2: two gdbus calls lose the session)
  printf '%s' "$PW" | python3 "$T/keyring_unlock_real.py" "$COLL" > /dev/null 2>> gkd.err
}
items() { gdbus call --session --dest org.freedesktop.secrets --object-path "$COLL" --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Collection Items 2>/dev/null | grep -o "$COLL/[A-Za-z0-9_]*"; }
for run in $(seq "$RUNS"); do
  D="run$run"; rm -rf "$D"; mkdir -p "$D"; unlock_login   # each run from an unlocked collection
  for it in $(items); do gdbus call --session --dest org.freedesktop.secrets --object-path "$it" --method org.freedesktop.Secret.Item.Delete > /dev/null 2>&1; done
  SEED=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  # KRR1
  r=$(timeout 10 ./keyring_check seal "$D/k1" "$SEED"); P1=${r#sealed }
  rr=$(timeout 10 ./keyring_check read "$D/k1")
  ./keyring_check form "$D/k1plain" "$SEED" > "$D/plain.txt"; PP=$(sed 's/^plain //' "$D/plain.txt")
  SZ=$(stat -c %s "$D/k1" 2>/dev/null); MO=$(stat -c %a "$D/k1" 2>/dev/null); HD=$(head -c 5 "$D/k1" 2>/dev/null)
  CLEAR=$(python3 -c "b=open('$D/k1','rb').read(); s=bytes.fromhex('$SEED'); print(int(s in b or '$SEED'.encode() in b))")
  NI=$(items | wc -l)
  ok=0; [ "${r%% *}" = sealed ] && [ "$rr" = "key $P1" ] && [ "$PP" = "$P1" ] && [ "$SZ" = 38 ] && [ "$MO" = 600 ] && [ "$HD" = DNK1S ] && [ "$CLEAR" = 0 ] && [ "$NI" = 1 ] && ok=1
  check KRR1 $ok "(run $run: ${r%% *} ${P1:0:16}..; read: ${rr:0:20}..; the plain form's key ${PP:0:16}..; 38 bytes? $SZ, mode $MO, head $HD, seed in clear $CLEAR, items $NI)"
  # KRR2: locked
  lock; t0=$(date +%s.%N); rr=$(timeout 10 ./keyring_check read "$D/k1"); rc=$?; t1=$(date +%s.%N)
  dt=$(python3 -c "print(round($t1 - $t0, 2))")
  ok=0; [ "$rc" != 124 ] && echo "$rr" | grep -q 'in a locked keyring (DNK1S)' && ok=1
  check KRR2 $ok "(run $run: ${rr:0:90}; in ${dt} s, timeout: $([ "$rc" = 124 ] && echo yes || echo no))"
  # KRR2b: the owner's login unlocks it; the read finds the key again
  unlock_login; rr=$(timeout 10 ./keyring_check read "$D/k1")
  ok=0; [ "$rr" = "key $P1" ] && ok=1
  check KRR2b $ok "(run $run: after the owner's login (UnlockWithMasterPassword): ${rr:0:20}..)"
  # KRR10: mt-node reads the sealed file through the real service
  if [ -x ./mt-node ]; then
    sk=$(timeout 15 ./mt-node --device-key "$D/k1" --show-keys 2>&1 | grep -o 'device key [0-9a-f]\{64\}' | head -1)
    pk=$(timeout 15 ./mt-node --device-key "$D/k1plain" --show-keys 2>&1 | grep -o 'device key [0-9a-f]\{64\}' | head -1)
    ok=0; [ -n "$sk" ] && [ "$sk" = "$pk" ] && ok=1
    check KRR10 $ok "(run $run: mt-node on the sealed file ${sk:11:16}.., on the plain form ${pk:11:16}..)"
  else check KRR10 0 "(mt-node not built here)"; fi
  # KRR3: the item deleted
  for it in $(items); do gdbus call --session --dest org.freedesktop.secrets --object-path "$it" --method org.freedesktop.Secret.Item.Delete > /dev/null 2>&1; done
  rr=$(timeout 10 ./keyring_check read "$D/k1")
  ok=0; echo "$rr" | grep -q 'names a key the keyring does not hold (DNK1S' && ok=1
  check KRR3 $ok "(run $run: ${rr:0:90}; items now $(items | wc -l))"
done
gnome-keyring-daemon --version > /dev/null 2>&1
pkill -u "$(id -u)" -f 'gnome-keyring-daemon --daemonize --components=secrets' 2>/dev/null
echo "== $PASS of $((PASS + FAIL)) pass"
[ "$FAIL" = 0 ]
