#!/usr/bin/env bash
# run.sh -- the single offline entrypoint (deliverable). Regenerates findings
# from the firmware image: build -> seeds -> baseline+novel campaigns ->
# triage -> metrics.json. No network, no GPU, no cloud (C3/C4).
#
# Usage:
#   ./run.sh                      # demo on the dummy_parser safety net
#   ./run.sh --target httpd       # real target (needs the desock handoff; see
#                                 #   docs/HTTPD_BRINGUP.md for current status)
#   ./run.sh --time 300           # per-campaign budget in seconds
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"

ROOTFS="${ROOTFS:-/home/alpha/Downloads/firm_router/firm-x/squashfs-root}"
TARGET_SEL="dummy"; TIME=60
while [ $# -gt 0 ]; do case "$1" in
  --target) TARGET_SEL="$2"; shift 2;;
  --time)   TIME="$2"; shift 2;;
  --rootfs) ROOTFS="$2"; shift 2;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done

case "$TARGET_SEL" in
  dummy) TARGET="$HERE/test_target/dummy_parser"; DESOCK=0;;
  httpd) TARGET="$ROOTFS/bin/httpd";             DESOCK=1;;
  *)     TARGET="$TARGET_SEL"; DESOCK=0;;
esac

echo "=== [1/5] build (offline) ==="
ROOTFS="$ROOTFS" ./build.sh

echo "=== [2/5] seeds (from the firmware image) ==="
if [ "$DESOCK" = 1 ]; then
  python3 gen_seeds.py --rootfs "$ROOTFS" --out seeds_baseline
  python3 gen_seeds.py --rootfs "$ROOTFS" --out seeds_novel --novel
else   # dummy_parser: plain HTTP-ish seeds, both modes identical (no config dep)
  mkdir -p seeds_baseline seeds_novel
  printf 'GET /goform/sys?name=A&host=localhost&mode=1\r\n\r\n' > seeds_baseline/s1
  printf 'POST /goform/setSys?x=1&y=2\r\n\r\n'                  > seeds_baseline/s2
  cp seeds_baseline/s1 seeds_novel/s1
  cp seeds_baseline/s2 seeds_novel/s2
fi

DF="${DESOCK:+}"; [ "$DESOCK" = 1 ] && DF="--desock" || DF=""
rss(){ grep -i 'Maximum resident set size' "$1" 2>/dev/null | grep -oE '[0-9]+' | head -1 | awk '{print int($1/1024)}'; }

echo "=== [3/5] BASELINE campaign (${TIME}s) ==="
/usr/bin/time -v ./run_fuzzer.sh --mode baseline --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds seeds_baseline --out out_baseline --timeout "$TIME" $DF \
    > out_baseline.log 2> out_baseline.time || true
RB=$(rss out_baseline.time)

echo "=== [4/5] NOVEL campaign (${TIME}s) ==="
/usr/bin/time -v ./run_fuzzer.sh --mode novel --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds seeds_novel --out out_novel --timeout "$TIME" $DF \
    > out_novel.log 2> out_novel.time || true
RN=$(rss out_novel.time)

echo "=== [5/5] triage + metrics ==="
rm -rf findings; python3 triage.py --out out_novel --target "$TARGET" \
    --rootfs "$ROOTFS" --mode novel ${DF} --findings findings \
    --auth-label "$([ "$DESOCK" = 1 ] && echo post-auth-if-session || echo pre-auth)"
python3 metrics.py --baseline out_baseline --novel out_novel \
    --peak-ram-mb-baseline "${RB:-0}" --peak-ram-mb-novel "${RN:-0}" \
    --findings findings --o metrics.json

echo; echo "=== DONE. findings/ + metrics.json written. ==="
ls findings 2>/dev/null | grep -v summary.json | sed 's/^/  finding: /' || true
