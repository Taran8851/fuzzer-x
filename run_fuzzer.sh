#!/usr/bin/env bash
# run_fuzzer.sh -- Orchestrator <-> Fuzzer CLI contract (ARCHITECTURE_REPORT §4).
#
# Usage:
#   ./run_fuzzer.sh --mode <baseline|novel> \
#                   --target <path/to/elf> \
#                   --rootfs <path/to/extracted_fs> \
#                   --seeds <path/to/seed_dir> \
#                   --out <path/to/output_dir> \
#                   --timeout <seconds> \
#                   [--desock] [--entrypoint <hex>] [--auth-label <label>]
set -euo pipefail
ulimit -c 0 2>/dev/null || true
HERE="$(cd "$(dirname "$0")" && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

MODE="novel"; TARGET=""; ROOTFS=""; SEEDS=""; OUT=""; TIMEOUT=60
DESOCK=0; ENTRYPOINT=""; AUTH_LABEL="pre-auth"

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)       MODE="$2";       shift 2;;
    --target)     TARGET="$2";     shift 2;;
    --rootfs)     ROOTFS="$2";     shift 2;;
    --seeds)      SEEDS="$2";      shift 2;;
    --out)        OUT="$2";        shift 2;;
    --timeout)    TIMEOUT="$2";    shift 2;;
    --desock)     DESOCK=1;        shift 1;;
    --entrypoint) ENTRYPOINT="$2"; shift 2;;
    --auth-label) AUTH_LABEL="$2"; shift 2;;
    *) echo "[run_fuzzer] unknown arg: $1" >&2; exit 2;;
  esac
done

[ -n "$TARGET" ] || { echo "[run_fuzzer] --target required" >&2; exit 2; }
[ -n "$ROOTFS" ] || { echo "[run_fuzzer] --rootfs required" >&2; exit 2; }
[ -n "$SEEDS"  ] || { echo "[run_fuzzer] --seeds required"  >&2; exit 2; }
[ -n "$OUT"    ] || { echo "[run_fuzzer] --out required"    >&2; exit 2; }

FZX="$HERE/target/release/fzxfuzz"
FT="$HERE/target/release/fzxtools"
AQT="$HERE/third_party/AFLplusplus/afl-qemu-trace"

[ -x "$FZX" ] && [ -x "$FT" ] || { ROOTFS="$ROOTFS" "$HERE/build.sh"; }

mkdir -p "$OUT"

# Auto-enable desock for known network daemons if caller didn't pass --desock
BASE_BIN="$(basename "$TARGET")"
if [ "$DESOCK" -eq 0 ]; then
  case "$BASE_BIN" in
    httpd|miniupnpd|dnrd|dhcps|udhcpd|vsftpd|smbd) DESOCK=1;;
  esac
fi

DF=""; [ "$DESOCK" -eq 1 ] && DF="--desock"
EP_FLAG=""; [ -n "$ENTRYPOINT" ] && EP_FLAG="--entrypoint $ENTRYPOINT"

# Stage 1: Offline static scout + token dictionary
"$FT" scout --target "$TARGET" --rootfs "$ROOTFS" \
    --o "$OUT/scout_profile.json" --tokens-out "$OUT/tokens.txt" || true

# Stage 2: Seed staging -- if caller supplies raw HTTP seeds for --mode novel,
# prepend the fixed 16-byte zeroed config prefix transparently so both modes
# accept the exact same --seeds directory (C2 fairness).
STAGED_SEEDS="$SEEDS"
if [ "$MODE" = "novel" ]; then
  STAGED_SEEDS="$OUT/seeds_staged"
  mkdir -p "$STAGED_SEEDS"
  for sf in "$SEEDS"/*; do
    [ -f "$sf" ] || continue
    bn="$(basename "$sf")"
    # Detect whether seed already starts with 16 zero bytes
    first16="$(od -An -tx1 -N16 "$sf" 2>/dev/null | tr -d ' \n' || true)"
    if [ "$first16" = "00000000000000000000000000000000" ]; then
      cp -f "$sf" "$STAGED_SEEDS/$bn"
    else
      { printf '\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0'; cat "$sf"; } > "$STAGED_SEEDS/$bn"
    fi
  done
fi

TOK_FLAG=""; [ -s "$OUT/tokens.txt" ] && TOK_FLAG="--tokens $OUT/tokens.txt"

# Stage 3: Coverage-guided co-fuzzing loop
# shellcheck disable=SC2086
"$FZX" --mode "$MODE" --target "$TARGET" --rootfs "$ROOTFS" \
    --seeds "$STAGED_SEEDS" --out "$OUT" --time "$TIMEOUT" \
    --aqt "$AQT" $DF $TOK_FLAG $EP_FLAG || true

# Stage 4: Fresh-process triage, dedup, minimization, reachability split
# shellcheck disable=SC2086
"$FT" triage --out "$OUT" --target "$TARGET" --rootfs "$ROOTFS" \
    --mode "$MODE" --aqt "$AQT" $DF --scout "$OUT/scout_profile.json" \
    --findings "$OUT/findings" --auth-label "$AUTH_LABEL"

# Metrics assembly (Section 4 contract)
if [ "$MODE" = "baseline" ]; then
  "$FT" metrics --mode baseline --baseline "$OUT" \
      --findings "$OUT/findings" --o "$OUT/metrics.json"
else
  "$FT" metrics --mode novel --novel "$OUT" \
      --findings "$OUT/findings" --o "$OUT/metrics.json"
fi

echo "[run_fuzzer] done: $OUT/metrics.json + $OUT/findings/"
