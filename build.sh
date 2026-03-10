#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT_DIR/pipboybridge/PipBoyBridge.c"
OUT="$ROOT_DIR/PipBoyBridge.dll"
GEN_SCRIPT="$ROOT_DIR/pipboybridge/scripts/generate_go_resource_map.py"
GEN_HEADER="$ROOT_DIR/pipboybridge/go_resource_map.generated.h"
PFQ_META="$ROOT_DIR/Interface/AddOns/pfQuest/db/meta.lua"
PFQ_OBJ_ENUS="$ROOT_DIR/Interface/AddOns/pfQuest/db/enUS/objects.lua"
MINHOOK_DIR="$ROOT_DIR/third_party/minhook"
STORMLIB_DIR="$ROOT_DIR/third_party/stormlib"
STORMLIB_BUILD_DIR="$STORMLIB_DIR/build-mingw"
STORMLIB_LIB="$STORMLIB_BUILD_DIR/libStormLib.a"

python3 "$GEN_SCRIPT" "$PFQ_META" "$PFQ_OBJ_ENUS" "$GEN_HEADER" >/dev/null

if [[ ! -d "$STORMLIB_DIR" ]]; then
  echo "Missing StormLib source at: $STORMLIB_DIR" >&2
  echo "Run: git clone --depth=1 https://github.com/ladislav-zezula/StormLib.git third_party/stormlib" >&2
  exit 1
fi
cmake -S "$STORMLIB_DIR" -B "$STORMLIB_BUILD_DIR" \
  -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_C_COMPILER=i686-w64-mingw32-gcc \
  -DCMAKE_CXX_COMPILER=i686-w64-mingw32-g++ \
  -DBUILD_SHARED_LIBS=OFF \
  -DSTORM_BUILD_TESTS=OFF \
  -DSTORM_USE_BUNDLED_LIBRARIES=ON >/dev/null

cmake --build "$STORMLIB_BUILD_DIR" -j8 >/dev/null

i686-w64-mingw32-g++ \
  -O2 \
  -shared \
  -s \
  -I"$MINHOOK_DIR/include" \
  -I"$MINHOOK_DIR/src" \
  -o "$OUT" \
  "$SRC" \
  "$MINHOOK_DIR/src/buffer.c" \
  "$MINHOOK_DIR/src/hook.c" \
  "$MINHOOK_DIR/src/trampoline.c" \
  "$MINHOOK_DIR/src/hde/hde32.c" \
  "$STORMLIB_LIB" \
  -nodefaultlibs \
  -Wl,-Bstatic \
  -lstdc++ \
  -lgcc \
  -lgcc_eh \
  -lpthread \
  -Wl,-Bdynamic \
  -lws2_32 \
  -lwininet \
  -lmingw32 \
  -lmoldname \
  -lmingwex \
  -lmsvcrt \
  -lkernel32 \
  -ladvapi32 \
  -lshell32 \
  -luser32 \
  -lkernel32

echo "Built: $OUT"
