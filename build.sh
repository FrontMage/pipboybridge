#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT_DIR/pipboybridge/PipBoyBridge.c"
OUT="$ROOT_DIR/PipBoyBridge.dll"
MINHOOK_DIR="$ROOT_DIR/third_party/minhook"

i686-w64-mingw32-gcc \
  -O2 \
  -std=gnu11 \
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
  -lws2_32 \
  -Wl,-Bstatic \
  -lwinpthread \
  -Wl,-Bdynamic \
  -static-libgcc

echo "Built: $OUT"
