#!/bin/bash
# mt-block on Linux with g++ (block-layer-spec 8c, "Linux and macOS"; round 975). Written beside the Windows way (a
# compile check of the source first, then the build); the source is the one file mt-block.cpp with the headers beside
# it, monocypher from tools/crypto and blst from this folder.
#
#   bash build-linux.sh check LLAMA_SRC OUT
#       compiles mt-block.cpp and links nothing (g++ -fsyntax-only): the first thing to pass on a new system. LLAMA_SRC is
#       the source folder of the project copy of llama.cpp (its include/, ggml/include/ and src/ are read; nothing is
#       built there).
#   bash build-linux.sh build LLAMA_SRC LLAMA_LIB OUT [NAME]
#       builds OUT/NAME (default mt-block) against libllama.so, libggml.so and libggml-base.so of LLAMA_LIB (the build of
#       that copy for this system: the program calls functions only the copy has, so a stock llama library does not
#       link), then runs its `selftest` once (pure: no model, no port). The program finds its libraries beside itself
#       ($ORIGIN): copy the libraries of LLAMA_LIB, the CPU ones too (libggml-cpu*.so: 8c reads the folder the program
#       is in), into OUT.
#
# Environment:
#   MT_DEFS      extra defines, e.g. "-DMT_NO_PAY" (the public form; the same branch as building with no tools/ledger
#                beside the tree)
#   MT_MEM_KB    the address space of the compiler in KB (default 3500000): the compile fails rather than page
#   CXX, CC      the compilers (default g++, gcc)
# blst is built from its portable C (__BLST_NO_ASM__): this folder holds the Windows assembly alone (blst/SOURCE.txt).
# Prints one line a step; exits non-zero at the first that fails, its messages kept in OUT/<step>.txt.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
USAGE="build-linux.sh check LLAMA_SRC OUT | build LLAMA_SRC LLAMA_LIB OUT [NAME]"
STEP="${1:-}"; SRC="${2:-}"
[ -n "$STEP" ] && [ -n "$SRC" ] || { echo "$USAGE"; exit 2; }
CXX="${CXX:-g++}"; CC="${CC:-gcc}"; DEFS="-DMT_BLOCK_WITH_FAKE -DMT_DRAW_BLST ${MT_DEFS:-}"
INC="-I$SRC/include -I$SRC/ggml/include -I$SRC/src"
[ -f "$SRC/include/llama.h" ] || { echo "STOP: no include/llama.h in $SRC"; exit 2; }
grep -q llama_mt_nextn_for_next_context "$SRC/src/llama-ext.h" 2>/dev/null || { echo "STOP: $SRC is not the project copy (no llama_mt_nextn_for_next_context in src/llama-ext.h)"; exit 2; }
ulimit -v "${MT_MEM_KB:-3500000}" 2>/dev/null || echo "note: the memory of the compiler is not bounded here (ulimit -v refused)"

if [ "$STEP" = check ]; then
  OUT="${3:-}"; [ -n "$OUT" ] || { echo "$USAGE"; exit 2; }
  mkdir -p "$OUT" || exit 2
  t0=$(date +%s)
  $CXX -std=c++17 -fsyntax-only -Wall $DEFS $INC "$HERE/mt-block.cpp" > "$OUT/check.txt" 2>&1; rc=$?
  t1=$(date +%s); el=$((t1 - t0))
  ours_e=$(grep -E ": (fatal )?error" "$OUT/check.txt" | grep -c "/mt-block/")
  ours_w=$(grep ": warning" "$OUT/check.txt" | grep -c "/mt-block/")
  all_e=$(grep -cE ": (fatal )?error" "$OUT/check.txt")
  led=no; [ -f "$HERE/../ledger/dn-econ.h" ] && led=yes
  echo "check: $CXX exit $rc in $el s; errors $all_e ($ours_e in the files of this folder), warnings in the files of this folder $ours_w; ledger header beside the tree: $led; defines: $DEFS"
  exit $rc
fi

if [ "$STEP" = build ]; then
  LIB="${3:-}"; OUT="${4:-}"; NAME="${5:-mt-block}"
  [ -n "$LIB" ] && [ -n "$OUT" ] || { echo "$USAGE"; exit 2; }
  mkdir -p "$OUT" || exit 2
  for l in libllama.so libggml.so libggml-base.so; do [ -f "$LIB/$l" ] || { echo "STOP: no $l in $LIB (the build of the project copy for this system)"; exit 2; }; done
  [ -e "$OUT/$NAME" ] && { echo "STOP: $OUT/$NAME exists (a new binary gets a new name)"; exit 2; }
  $CC -c -O2 "$HERE/../crypto/monocypher/monocypher.c" -o "$OUT/monocypher.o" > "$OUT/monocypher.txt" 2>&1 || { echo "monocypher: not built"; exit 3; }
  $CC -c -O2 -fno-builtin -fPIC -D__BLST_NO_ASM__ "$HERE/blst/src/server.c" -o "$OUT/blst-server.o" > "$OUT/blst.txt" 2>&1 || { echo "blst (server.c, portable C): not built"; exit 3; }
  t0=$(date +%s)
  if ! $CXX -std=c++17 -O2 -Wall $DEFS $INC "$HERE/mt-block.cpp" "$OUT/monocypher.o" "$OUT/blst-server.o" -L"$LIB" -lllama -lggml -lggml-base "-Wl,-rpath,\$ORIGIN" -pthread -ldl -o "$OUT/$NAME" > "$OUT/build.txt" 2>&1; then
    echo "$NAME: not built:"; grep -m4 -E ": (fatal )?error" "$OUT/build.txt"; exit 3
  fi
  t1=$(date +%s); el=$((t1 - t0)); nw=$(grep ": warning" "$OUT/build.txt" | grep -c "/mt-block/")
  echo "built $OUT/$NAME in $el s; warnings in the files of this folder $nw"
  CUDA_VISIBLE_DEVICES=-1 LD_LIBRARY_PATH="$LIB" "$OUT/$NAME" selftest > "$OUT/selftest.txt" 2>&1; rc=$?
  nl=$(grep -c . "$OUT/selftest.txt"); nwr=$(grep -c WRONG "$OUT/selftest.txt"); ver=$(grep -m1 "mt-block v" "$OUT/selftest.txt" | cut -c1-160)
  echo "selftest: exit $rc, $nl lines, $nwr holding WRONG; $ver"
  exit $rc
fi
echo "STOP: the step is check or build"; exit 2
