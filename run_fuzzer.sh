#!/usr/bin/env bash
# run_fuzzer.sh -- drive one AFL++ (QEMU mode) campaign over the ARM target.
#
# The engine is stock afl-fuzz in qemu mode; ALL of the novelty is injected
# through liboracle.so (config-channel co-fuzzing seam + oracles). BASELINE
# and NOVEL differ ONLY by ORACLE_MODE, so the comparison is fair: same
# afl-qemu-trace coverage, same seeds, same hardware, same desock shim.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
AFL="$HERE/third_party/AFLplusplus"

MODE=novel TARGET= ROOTFS= SEEDS= OUT= TIMEOUT=120 DESOCK=0 HANG=2000
while [ $# -gt 0 ]; do case "$1" in
  --mode)    MODE="$2"; shift 2;;
  --target)  TARGET="$2"; shift 2;;
  --rootfs)  ROOTFS="$2"; shift 2;;
  --seeds)   SEEDS="$2"; shift 2;;
  --out)     OUT="$2"; shift 2;;
  --timeout) TIMEOUT="$2"; shift 2;;
  --hang)    HANG="$2"; shift 2;;
  --desock)  DESOCK=1; shift;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done

: "${TARGET:?--target required}"; : "${ROOTFS:?--rootfs required}"
: "${SEEDS:?--seeds required}"; : "${OUT:?--out required}"
[ "$MODE" = novel ] || [ "$MODE" = baseline ] || { echo "mode must be novel|baseline"; exit 2; }
[ -x "$AFL/afl-fuzz" ] && [ -x "$AFL/afl-qemu-trace" ] || { echo "engine not built; run ./build.sh"; exit 1; }

# --- guest (target) environment ---------------------------------------------
# afl-qemu-trace inherits this process's env and passes it to the guest.
export QEMU_LD_PREFIX="$ROOTFS"          # sysroot for the uClibc loader
export AFL_PRELOAD="/lib/liboracle.so"   # LD_PRELOAD into the guest only
export ORACLE_MODE="$MODE"
if [ "$DESOCK" = 1 ]; then export ORACLE_DESOCK=1; else export ORACLE_STDIN_TARGET=1; fi

# --- fuzzer knobs -----------------------------------------------------------
export AFL_SKIP_CPUFREQ=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_SKIP_BIN_CHECK=1              # target is a foreign (ARM) binary
export AFL_NO_AFFINITY=1
export AFL_AUTORESUME=1

mkdir -p "$OUT"
echo "[*] mode=$MODE desock=$DESOCK target=$(basename "$TARGET") timeout=${TIMEOUT}s"
set -x
"$AFL/afl-fuzz" -Q -t "$HANG" -i "$SEEDS" -o "$OUT" -V "$TIMEOUT" -- "$TARGET"
