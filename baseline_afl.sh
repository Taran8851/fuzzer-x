#!/usr/bin/env bash
# baseline_afl.sh -- constraint C2: the organizer-mandated SOTA baseline.
#
# Runs STOCK AFL++ in qemuafl mode (-Q) against the same ARM target, through
# the same liboracle.so bring-up shim, the same afl-qemu-trace coverage, the
# same seeds and the same wall-clock budget as the project's own LibAFL engine.
# Nothing here is specialised to our engine; it is upstream afl-fuzz driving
# upstream afl-qemu-trace, so the comparison in docs/BASELINE.md is fair.
#
# Usage:
#   ./baseline_afl.sh --target test_target/dummy_parser \
#       --rootfs $ROOTFS --seeds test_target/seeds \
#       --out out_afl_baseline --timeout 30
#   ./baseline_afl.sh --target $ROOTFS/bin/httpd --rootfs $ROOTFS \
#       --seeds seeds_httpd --out out_afl_httpd --timeout 60 --desock
#
# After the run it parses <out>/default/fuzzer_stats into <out>/afl_stats.json.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; cd "$HERE"

AFL_DIR="$HERE/third_party/AFLplusplus"
AFL_FUZZ="$AFL_DIR/afl-fuzz"

# --- args (same style as run.sh) --------------------------------------------
TARGET=""; ROOTFS="${ROOTFS:-/home/alpha/Downloads/firm_router/firm-x/squashfs-root}"
SEEDS=""; OUT=""; TIMEOUT=60; DESOCK=0
while [ $# -gt 0 ]; do case "$1" in
  --target)  TARGET="$2";  shift 2;;
  --rootfs)  ROOTFS="$2";  shift 2;;
  --seeds)   SEEDS="$2";   shift 2;;
  --out)     OUT="$2";     shift 2;;
  --timeout) TIMEOUT="$2"; shift 2;;
  --desock)  DESOCK=1;     shift 1;;
  *) echo "unknown arg: $1" >&2; exit 2;;
esac; done

[ -n "$TARGET" ] || { echo "[!] --target required" >&2; exit 2; }
[ -n "$SEEDS"  ] || { echo "[!] --seeds required"  >&2; exit 2; }
[ -n "$OUT"    ] || { echo "[!] --out required"    >&2; exit 2; }
[ -x "$AFL_FUZZ" ] || { echo "[!] afl-fuzz missing: $AFL_FUZZ" >&2; exit 1; }

# --- shim env: identical to the project's own campaigns ---------------------
# afl-fuzz translates AFL_PRELOAD into the guest LD_PRELOAD under qemu.
# QEMU_LD_PREFIX + the ORACLE_* vars are passed through to the guest process.
export AFL_PRELOAD="/lib/liboracle.so"
export QEMU_LD_PREFIX="$ROOTFS"
export ORACLE_MODE="baseline"
if [ "$DESOCK" -eq 1 ]; then
  export ORACLE_DESOCK=1
  unset ORACLE_STDIN_TARGET 2>/dev/null || true
else
  export ORACLE_STDIN_TARGET=1
  unset ORACLE_DESOCK 2>/dev/null || true
fi

# --- AFL knobs for this (headless, no-root) environment ---------------------
export AFL_SKIP_CPUFREQ=1
export AFL_SKIP_BIN_CHECK=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_NO_AFFINITY=1
export AFL_AUTORESUME=1
# We cannot `sudo tee /proc/sys/kernel/core_pattern`; if afl-fuzz still aborts
# on the core_pattern check, let it proceed anyway.
export AFL_IGNORE_PROBLEMS=1
export AFL_IGNORE_SEED_PROBLEMS=1
export AFL_INST_LIBS=1
ulimit -c 0 2>/dev/null || true

mkdir -p "$OUT"

echo "=== AFL++ baseline (qemuafl -Q) : ${TIMEOUT}s ==="
echo "    target = $TARGET"
echo "    seeds  = $SEEDS   out = $OUT   desock = $DESOCK"
echo "    AFL_PRELOAD=$AFL_PRELOAD QEMU_LD_PREFIX=$QEMU_LD_PREFIX ORACLE_MODE=$ORACLE_MODE"

# The mandated command: stock afl-fuzz, qemu mode, timed run (-t 2000+ skips
# slow dry-run seeds cleanly, matching LibAFL's 2000ms hang timeout).
set +e
"$AFL_FUZZ" -Q -t 2000+ -i "$SEEDS" -o "$OUT" -V "$TIMEOUT" -- "$TARGET"
AFL_RC=$?
set -e
echo "[*] afl-fuzz exited rc=$AFL_RC"

# --- parse <out>/default/fuzzer_stats -> <out>/afl_stats.json ---------------
STATS="$OUT/default/fuzzer_stats"
JSON="$OUT/afl_stats.json"

# key reader: `name : value` lines; prints the (trimmed) value, or "" if absent.
stat_val() {
  [ -f "$STATS" ] || { echo ""; return; }
  awk -F: -v k="$1" '
    { key=$1; sub(/[ \t]+$/,"",key);
      if (key==k) { sub(/^[^:]*:[ \t]*/,""); sub(/[ \t]+$/,""); print; exit } }
  ' "$STATS"
}

EXECS_PS=$(stat_val execs_per_sec)
EXECS_DONE=$(stat_val execs_done)
EDGES=$(stat_val edges_found)
CRASHES=$(stat_val saved_crashes)
HANGS=$(stat_val saved_hangs)
START=$(stat_val start_time)

# time-to-first-finding: earliest mtime of any saved crash/hang minus start_time.
TTFF="null"
if [ -n "$START" ]; then
  EARLIEST=""
  for f in "$OUT"/default/crashes/id:* "$OUT"/default/hangs/id:*; do
    [ -e "$f" ] || continue
    m=$(stat -c %Y "$f" 2>/dev/null) || continue
    if [ -z "$EARLIEST" ] || [ "$m" -lt "$EARLIEST" ]; then EARLIEST="$m"; fi
  done
  if [ -n "$EARLIEST" ]; then
    d=$(( EARLIEST - START ))
    [ "$d" -lt 0 ] && d=0
    TTFF="$d"
  fi
fi

# emit JSON; numeric keys fall back to null when the stat line was missing.
jnum() { if [ -n "$1" ]; then printf '%s' "$1"; else printf 'null'; fi; }

cat > "$JSON" <<EOF
{
  "execs_per_sec": $(jnum "$EXECS_PS"),
  "execs_done": $(jnum "$EXECS_DONE"),
  "edges_found": $(jnum "$EDGES"),
  "saved_crashes": $(jnum "$CRASHES"),
  "saved_hangs": $(jnum "$HANGS"),
  "time_to_first_finding_sec": $TTFF
}
EOF

echo "[*] wrote $JSON"
cat "$JSON"
