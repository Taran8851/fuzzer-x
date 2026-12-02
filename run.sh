#!/usr/bin/env bash
# run.sh -- the single offline entrypoint (deliverable). Regenerates findings
# from the firmware image: build -> seeds -> baseline+novel LibAFL campaigns ->
# triage -> metrics.json. No network, no GPU, no cloud (C3/C4).
#
#   ./run.sh                 # demo on the dummy_parser safety net
#   ./run.sh --target httpd   # real target (see docs/HTTPD_BRINGUP.md)
#   ./run.sh --time 300       # per-campaign budget in seconds
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"
export PATH="$HOME/.cargo/bin:$PATH"

ROOTFS="${ROOTFS:-/home/alpha/Downloads/firm_router/firm-x/squashfs-root}"
TARGET_SEL="dummy"; TIME=60
while [ $# -gt 0 ]; do case "$1" in
  --target) TARGET_SEL="$2"; shift 2;;
  --time)   TIME="$2"; shift 2;;
  --rootfs) ROOTFS="$2"; shift 2;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done

case "$TARGET_SEL" in
  dummy) TARGET="$HERE/test_target/dummy_parser"; DF="";          AUTH="pre-auth";;
  httpd) TARGET="$ROOTFS/bin/httpd";             DF="--desock";   AUTH="pre-auth-if-session";;
  *)     TARGET="$TARGET_SEL";                    DF="";          AUTH="pre-auth";;
esac

FZX="$HERE/target/release/fzxfuzz"
FT="$HERE/target/release/fzxtools"

echo "=== [1/5] build (offline) ==="
ROOTFS="$ROOTFS" ./build.sh

echo "=== [2/5] seeds (from the firmware image) ==="
if [ -n "$DF" ]; then
  "$FT" seeds --rootfs "$ROOTFS" --out seeds_baseline
  "$FT" seeds --rootfs "$ROOTFS" --out seeds_novel --novel
else   # dummy_parser: plain HTTP-ish seeds, both modes identical (no config dep)
  mkdir -p seeds_baseline seeds_novel
  printf 'GET /goform/sys?name=A&host=localhost&mode=1\r\n\r\n' > seeds_baseline/s1
  printf 'POST /goform/setSys?x=1&y=2\r\n\r\n'                  > seeds_baseline/s2
  cp seeds_baseline/s1 seeds_novel/s1
  cp seeds_baseline/s2 seeds_novel/s2
fi

# Static recon (scout) + structure-aware token dictionary from the firmware.
"$FT" scout --target "$ROOTFS/bin/httpd" --o scout.json >/dev/null 2>&1 || true
{ strings -n 5 "$ROOTFS/bin/httpd" | grep -oE '/goform/[A-Za-z0-9_]+' | sort -u
  printf 'GET\nPOST\nHost:\nContent-Length:\nHTTP/1.1\n&\n=\n'
  grep -rhoE 'name="[A-Za-z0-9_]{2,20}"' "$ROOTFS"/webroot_ro 2>/dev/null \
    | sed 's/name="//;s/"//' | sort -u | head -40
} > tokens.txt 2>/dev/null || true
TOK=""; [ -s tokens.txt ] && TOK="--tokens tokens.txt"

echo "=== [3/5] BASELINE campaign (${TIME}s) ==="
"$FZX" --mode baseline --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds seeds_baseline --out out_baseline --time "$TIME" $DF $TOK || true

echo "=== [4/5] NOVEL campaign (${TIME}s) ==="
"$FZX" --mode novel --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds seeds_novel --out out_novel --time "$TIME" $DF $TOK || true

echo "=== [5/5] triage + metrics ==="
rm -rf findings
"$FT" triage --out out_novel --target "$TARGET" --rootfs "$ROOTFS" \
    --mode novel $DF --findings findings --auth-label "$AUTH"
"$FT" metrics --baseline out_baseline --novel out_novel \
    --findings findings --o metrics.json

echo; echo "=== DONE. findings/ + metrics.json written. ==="
ls findings 2>/dev/null | grep -v summary.json | sed 's/^/  finding: /' || true
