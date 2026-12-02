# C2 Baseline: Stock AFL++ (qemuafl) vs. the LibAFL Novel Engine

Constraint **C2** requires the project to be measured against the
organizer-mandated state-of-the-art tool. That tool is **AFL++ in qemuafl
mode** (`afl-fuzz -Q`, driving `afl-qemu-trace` for ARM user-mode coverage).
This document records the baseline command, argues why it is a *fair* baseline,
and tabulates the head-to-head result against the project's own LibAFL engine.

## Why this is a fair baseline

The baseline is **stock, unmodified** AFL++ (`third_party/AFLplusplus/afl-fuzz`,
version `++5.04a`) and **stock** `afl-qemu-trace`. We give it every advantage
the novel engine has, and change nothing that would tilt the comparison:

| Held equal | How |
|---|---|
| **Target shim** | Same `liboracle.so` via `AFL_PRELOAD=/lib/liboracle.so`, run in `ORACLE_MODE=baseline`. Both engines see the identical instrumented process. |
| **Seeds** | Same seed corpus directory passed with `-i`. |
| **Coverage** | Same `afl-qemu-trace` edge coverage. The novel engine drives the *same* qemuafl forkserver, so neither side has a coverage-signal advantage. |
| **Loader / env** | Same `QEMU_LD_PREFIX=$ROOTFS`, same `ORACLE_STDIN_TARGET=1` (stdin targets) or `ORACLE_DESOCK=1` (the httpd daemon). |
| **Hardware** | Same machine (13th Gen Intel Core i7-13650HX, 20 cores). |
| **Wall-clock** | Equal `-V <timeout>` budget, matched to the novel engine's per-campaign budget. |

The only variable left is **the fuzzer engine itself** — exactly what C2 asks us
to isolate.

## Exact command

```sh
./baseline_afl.sh \
    --target test_target/dummy_parser \
    --rootfs  "$ROOTFS" \
    --seeds   test_target/seeds \
    --out     out_afl_baseline \
    --timeout 30
# httpd (network daemon) adds --desock:
./baseline_afl.sh --target "$ROOTFS/bin/httpd" --rootfs "$ROOTFS" \
    --seeds seeds_httpd --out out_afl_httpd --timeout 60 --desock
```

Under the hood `baseline_afl.sh` runs the mandated invocation:

```sh
AFL_PRELOAD=/lib/liboracle.so QEMU_LD_PREFIX=$ROOTFS \
ORACLE_MODE=baseline ORACLE_STDIN_TARGET=1 \
AFL_SKIP_CPUFREQ=1 AFL_SKIP_BIN_CHECK=1 \
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_AFFINITY=1 \
AFL_AUTORESUME=1 AFL_IGNORE_PROBLEMS=1 \
  third_party/AFLplusplus/afl-fuzz -Q -i <seeds> -o <out> -V <timeout> -- <target>
```

After the run it parses `<out>/default/fuzzer_stats` into `<out>/afl_stats.json`
(`execs_per_sec`, `execs_done`, `edges_found`, `saved_crashes`, `saved_hangs`,
and a computed `time_to_first_finding_sec` = earliest `crashes/`|`hangs/`
`id:*` mtime minus `start_time`).

## Results

### dummy_parser (Layer-A safety net, 4 seeded bugs) — equal 30 s budget

Measured numbers. AFL++ from `out_afl_baseline/afl_stats.json` (this run);
the LibAFL novel engine from the project's own `metrics.json` 30 s campaign.

| Axis | AFL++ baseline (qemuafl) | LibAFL novel engine |
|---|---|---|
| execs/sec | 1643.15 | 1010.62 |
| edges / coverage | 64 edges (`edges_found`) | 53 corpus entries retained¹ |
| time-to-first-finding | 2 s | 3 s |
| unique findings | 3 saved crashes, 0 hangs² | 65 raw solutions (pre-triage)² |

¹ The novel engine reports retained corpus entries rather than a raw
`edges_found` counter; both ran the same `afl-qemu-trace` coverage map, so
coverage *signal* is identical and only the bookkeeping differs.

² "Unique findings" are counted differently by each tool: AFL++ dedups by its
own coverage map (3 crashing inputs saved, the DoS/hang bug not saved within
the 30 s budget absent an explicit `-t` hang timeout); the novel engine's raw
solution count (65) is before the project's triage/dedup stage. These are not
directly comparable without running both through the shared triage; the raw
figures are given as-measured.

### httpd (real target)

| Axis | AFL++ baseline | LibAFL novel engine |
|---|---|---|
| all axes | **pending** — deferred-forkserver throughput work | **pending** |

The httpd row is intentionally left pending: the networked daemon requires the
deferred-forkserver / desock throughput path (`--desock`, `ORACLE_DESOCK=1`) to
reach steady-state exec rates, which is still in progress. Once that lands,
re-run `baseline_afl.sh --desock` and fill this row from `afl_stats.json`.

## Reproducing

```sh
ROOTFS=/home/alpha/Downloads/firm_router/firm-x/squashfs-root \
  ./baseline_afl.sh --target test_target/dummy_parser --rootfs "$ROOTFS" \
    --seeds test_target/seeds --out out_afl_baseline --timeout 30
cat out_afl_baseline/afl_stats.json
```
