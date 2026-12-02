#!/usr/bin/env bash
# run.sh -- single offline end-to-end entrypoint (PS Section 7 deliverable).
#
# Full autonomous chain (no network, no cloud, GPU = 0):
#   1. Ingest & unpack firmware image (if --firmware <img.bin> supplied)
#   2. Build ARMv7 uClibc shim + Rust workspace (offline when vendored)
#   3. Catalog attack surface + static scout + offline seed/token mining
#   4. Equal-time BASELINE vs NOVEL campaigns (+ optional stock AFL++ -Q SOTA)
#   5. Fresh-process triage, dedup, minimization, reachability split, metrics
#
# Examples:
#   ./run.sh                                          # Layer-A safety-net demo (5 seeded bugs incl. C1)
#   ./run.sh --rootfs /path/to/squashfs-root --target httpd --time 300 --with-afl
#   ./run.sh --firmware /path/to/firmware.bin --time 300 --with-afl
set -euo pipefail
ulimit -c 0 2>/dev/null || true
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
export PATH="$HOME/.cargo/bin:$PATH"

FIRMWARE=""
ROOTFS="${ROOTFS:-}"
TARGET_SEL="dummy"
TIME=60
WITH_AFL=0
ENTRYPOINT=""
RUN_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --firmware)   FIRMWARE="$2";   shift 2;;
    --rootfs)     ROOTFS="$2";     shift 2;;
    --target)     TARGET_SEL="$2"; shift 2;;
    --time)       TIME="$2";       shift 2;;
    --with-afl)   WITH_AFL=1;      shift 1;;
    --entrypoint) ENTRYPOINT="$2"; shift 2;;
    --out)        RUN_DIR="$2";    shift 2;;
    *) echo "[run.sh] unknown arg: $1" >&2; exit 2;;
  esac
done

# --- [0/6] Optional offline firmware unpack (PS Section 4: Ingest) ----------
if [ -n "$FIRMWARE" ]; then
  [ -f "$FIRMWARE" ] || { echo "[!] firmware image not found: $FIRMWARE" >&2; exit 2; }
  UNPACK_DIR="$HERE/unpacked_fw"
  rm -rf "$UNPACK_DIR"
  mkdir -p "$UNPACK_DIR"
  echo "=== [0/6] unpacking firmware image offline: $FIRMWARE ==="
  if command -v binwalk >/dev/null 2>&1; then
    binwalk -e --directory "$UNPACK_DIR" "$FIRMWARE" >/dev/null 2>&1 || true
    FOUND_ROOT="$(find "$UNPACK_DIR" -maxdepth 4 -type d -name 'squashfs-root*' | head -n 1 || true)"
    [ -n "$FOUND_ROOT" ] && ROOTFS="$FOUND_ROOT"
  fi
  if [ -z "$ROOTFS" ] && command -v unsquashfs >/dev/null 2>&1; then
    # Scan firmware image for embedded SquashFS magic (hsqs / sqsh) offline
    SQ_OFF="$(python3 -c '
import sys
d = open(sys.argv[1], "rb").read()
for m in (b"hsqs", b"sqsh"):
    p = d.find(m)
    if p != -1:
        print(p); sys.exit(0)
' "$FIRMWARE" 2>/dev/null || true)"
    if [ -n "$SQ_OFF" ]; then
      echo "[*] found embedded SquashFS at byte offset $SQ_OFF"
      tail -c "+$((SQ_OFF + 1))" "$FIRMWARE" > "$UNPACK_DIR/rootfs.sqsh"
      unsquashfs -f -d "$UNPACK_DIR/squashfs-root" "$UNPACK_DIR/rootfs.sqsh" >/dev/null 2>&1 || true
    else
      unsquashfs -f -d "$UNPACK_DIR/squashfs-root" "$FIRMWARE" >/dev/null 2>&1 || true
    fi
    [ -d "$UNPACK_DIR/squashfs-root" ] && ROOTFS="$UNPACK_DIR/squashfs-root"
  fi
  [ -n "$ROOTFS" ] && [ -d "$ROOTFS" ] || {
    echo "[!] could not auto-extract rootfs from $FIRMWARE; unpack squashfs and pass --rootfs <dir>" >&2
    exit 1
  }
  echo "[*] extracted rootfs -> $ROOTFS"
  [ "$TARGET_SEL" = "dummy" ] && TARGET_SEL="httpd"
fi

if [ -z "$ROOTFS" ] && [ "$TARGET_SEL" = "dummy" ]; then
  SYSROOT="$HERE/third_party/armv7-eabihf--uclibc--stable/arm-buildroot-linux-uclibcgnueabihf/sysroot"
  if [ -d "$SYSROOT/lib" ]; then
    ROOTFS="$SYSROOT"
    echo "[*] dummy mode: using Bootlin ARMv7 uClibc sysroot -> $ROOTFS"
  fi
fi

[ -n "$ROOTFS" ] || {
  echo "[!] set ROOTFS=/path/to/squashfs-root or pass --rootfs <dir> / --firmware <image.bin>" >&2
  exit 2
}

case "$TARGET_SEL" in
  dummy) TARGET="$HERE/test_target/dummy_parser"; DF="";         HANG_FLAG="--hang 250";  AUTH="pre-auth";         PERSIST="";;
  httpd) TARGET="$ROOTFS/bin/httpd";              DF="--desock"; HANG_FLAG="--hang 2000"; AUTH="pre-auth-if-session"; PERSIST="${PERSIST_ADDR:-0x1bc70}";;
  *)     TARGET="$TARGET_SEL";                    DF="";         HANG_FLAG="--hang 2000"; AUTH="pre-auth";         PERSIST="${PERSIST_ADDR:-}";;
esac

# Create a unique per-run output directory accumulating every artifact together
TARGET_TAG="$(basename "$TARGET" | tr -cd 'A-Za-z0-9_-')"
if [ -z "$RUN_DIR" ]; then
  STAMP="$(date +%Y%m%d_%H%M%S)"
  RUN_DIR="$HERE/runs/run_${STAMP}_${TARGET_TAG}"
fi
mkdir -p "$RUN_DIR"
ln -sfn "$RUN_DIR" "$HERE/runs/latest" 2>/dev/null || true
echo "[*] run output folder -> $RUN_DIR"

FZX="$HERE/target/release/fzxfuzz"
FT="$HERE/target/release/fzxtools"
AQT="$HERE/third_party/AFLplusplus/afl-qemu-trace"
EP_FLAG=""; [ -n "$ENTRYPOINT" ] && EP_FLAG="--entrypoint $ENTRYPOINT"
# QEMU persistent loop (HSPFuzzer-style connection reuse): ~1500x httpd speedup.
# Mutually exclusive with --entrypoint; set PERSIST_ADDR= to disable.
PE_FLAG=""; [ -n "$PERSIST" ] && [ -z "$ENTRYPOINT" ] && PE_FLAG="--persistent-addr $PERSIST"

echo "=== [1/6] build (offline) ==="
ROOTFS="$ROOTFS" ./build.sh

echo "=== [2/6] catalog + static scout ==="
"$FT" catalog --rootfs "$ROOTFS" --o "$RUN_DIR/attack_surface.json" || true
"$FT" scout --target "$TARGET" --rootfs "$ROOTFS" \
    --o "$RUN_DIR/scout_profile.json" --tokens-out "$RUN_DIR/tokens.txt" || true
TOK=""; [ -s "$RUN_DIR/tokens.txt" ] && TOK="--tokens $RUN_DIR/tokens.txt"

echo "=== [3/6] seeds (derived offline from firmware image) ==="
if [ "$TARGET_SEL" = "dummy" ]; then
  "$FT" seeds --dummy --out "$RUN_DIR/seeds_baseline"
  "$FT" seeds --dummy --out "$RUN_DIR/seeds_novel" --novel
else
  "$FT" seeds --rootfs "$ROOTFS" --out "$RUN_DIR/seeds_baseline"
  "$FT" seeds --rootfs "$ROOTFS" --out "$RUN_DIR/seeds_novel" --novel
fi

echo "=== [4/6] BASELINE campaign (${TIME}s, config seam OFF) ==="
# shellcheck disable=SC2086
"$FZX" --mode baseline --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds "$RUN_DIR/seeds_baseline" --out "$RUN_DIR/out_baseline" --time "$TIME" \
    --aqt "$AQT" $DF $HANG_FLAG $TOK $EP_FLAG $PE_FLAG || true

AFL_FLAG=""
if [ "$WITH_AFL" -eq 1 ] && [ -x "$HERE/third_party/AFLplusplus/afl-fuzz" ]; then
  echo "=== [4b/6] STOCK AFL++ SOTA baseline (qemuafl -Q, ${TIME}s) ==="
  # shellcheck disable=SC2086
  ./baseline_afl.sh --target "$TARGET" --rootfs "$ROOTFS" \
      --seeds "$RUN_DIR/seeds_baseline" --out "$RUN_DIR/out_afl_baseline" --timeout "$TIME" $DF || true
  AFL_FLAG="--afl $RUN_DIR/out_afl_baseline"
fi

echo "=== [5/6] NOVEL campaign (${TIME}s, config co-fuzzing seam ON) ==="
# shellcheck disable=SC2086
"$FZX" --mode novel --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds "$RUN_DIR/seeds_novel" --out "$RUN_DIR/out_novel" --time "$TIME" \
    --aqt "$AQT" $DF $HANG_FLAG $TOK $EP_FLAG $PE_FLAG || true

echo "=== [6/6] triage + evidence + metrics ==="
# shellcheck disable=SC2086
"$FT" triage --out "$RUN_DIR/out_novel" --target "$TARGET" --rootfs "$ROOTFS" \
    --mode novel --aqt "$AQT" $DF --scout "$RUN_DIR/scout_profile.json" \
    --findings "$RUN_DIR/findings" --auth-label "$AUTH"
# Also triage baseline for fair finding-depth comparison
# shellcheck disable=SC2086
"$FT" triage --out "$RUN_DIR/out_baseline" --target "$TARGET" --rootfs "$ROOTFS" \
    --mode baseline --aqt "$AQT" $DF --scout "$RUN_DIR/scout_profile.json" \
    --findings "$RUN_DIR/findings_baseline" --auth-label "$AUTH" || true

# shellcheck disable=SC2086
"$FT" metrics --mode novel --baseline "$RUN_DIR/out_baseline" --novel "$RUN_DIR/out_novel" $AFL_FLAG \
    --findings "$RUN_DIR/findings" --o "$RUN_DIR/metrics.json"

echo
echo "=== DONE. All outputs saved in: $RUN_DIR ==="
echo "  (also symlinked at: $HERE/runs/latest)"
echo "  $RUN_DIR/attack_surface.json  (candidate binaries)"
echo "  $RUN_DIR/scout_profile.json   (target ELF profile)"
echo "  $RUN_DIR/metrics.json         (C2/C3 comparison + host specs)"
echo "  $RUN_DIR/findings/REPORT.md   (coordinated disclosure summary)"
echo "  $RUN_DIR/findings/summary.json"
ls -d "$RUN_DIR"/findings/finding_* 2>/dev/null | sed 's/^/  /' || true
