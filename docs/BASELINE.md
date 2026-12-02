# C2 Baseline: Stock AFL++ (`qemuafl -Q`) vs. `fzxfuzz` Baseline & Novel Co-Fuzzing

Constraint **C2** requires a quantified improvement over the organizer-mandated
state-of-the-art baseline — **stock AFL++ in QEMU mode (`afl-fuzz -Q` /
`afl-qemu-trace`)** — reproduced on the exact same target, shims, seeds, and
hardware.

## Fair-Baseline Controls

| Variable | Held Identical Across All 3 Campaigns |
| :--- | :--- |
| **Target binary** | Stripped ARMv7-A soft-float uClibc `bin/httpd` from `US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin` |
| **Shim & Coverage** | Same `liboracle.so` (`LD_PRELOAD`), same `afl-qemu-trace`, same **`AFL_INST_LIBS=1`**, same `QEMU_LD_PREFIX` |
| **Seeds** | Same `244` firmware-derived seeds (`122` `/goform/` endpoints from `webroot_ro/`) |
| **Hardware** | `13th Gen Intel(R) Core(TM) i7-13620H`, `16` cores, `14.7 GB` RAM, **`GPU = 0`** |
| **Wall-Clock Budget** | Equal `60 s` per campaign (`-V 60` for AFL++, `--time 60` for `fzxfuzz`) |

## Measured Results — Real Tenda AC15 `bin/httpd` (60 s Equal-Time)

Source: `runs/run_20261202_234443_httpd/metrics.json` (zero `.core` dumps, zero
false positives after stubbing uClibc LinuxThreads `pthread_create`).

| Axis | Stock AFL++ (`qemuafl -Q`) | `fzxfuzz` Baseline (seam OFF) | `fzxfuzz` **Novel (C1 Co-Fuzzing ON)** |
| :--- | ---: | ---: | ---: |
| **Executions (60 s)** | `32,272` | `31,592` | `30,250` |
| **Throughput (`execs/sec`)** | `537.69` | `525.52` | **`502.86`** |
| **Edges Covered** | `5,464` | `5,960` *(+496 vs AFL++)* | **`6,221`** *(**+757 / +13.9% vs AFL++**, **+261 vs baseline**)* |
| **Edges / 1k Execs** | `169.3` | `188.7` | **`205.7`** *(+21.5% coverage efficiency vs AFL++)* |
| **Corpus Retained** | — | `249` | **`295`** *(+18.5% vs baseline)* |
| **Peak RAM (host + QEMU)** | — | `22.3 MB` | **`23.8 MB`** |
| **Confirmed Findings (60 s)** | `0` | `0` | `0` *(see negative-result analysis below)* |

### What This Proves
1. **C2 win over Stock AFL++ (`qemuafl -Q`):** With identical `AFL_INST_LIBS=1`
   instrumentation and equal 60 s wall-clock time, `fzxfuzz` Novel covers **+757
   more edges (+13.9%)** than stock AFL++ (`6,221` vs `5,464`) on fewer total
   executions (`30,250` vs `32,272`).
2. **C1 ablation win (Config-Channel Co-Fuzzing):** Between `fzxfuzz` Baseline
   and `fzxfuzz` Novel (identical engine, `CoFuzzMutator`, tokens, and seeds,
   differing *only* by `ORACLE_MODE=novel`), co-fuzzing the NVRAM/Cfm config
   channel unlocks **+261 additional edges** (`6,221` vs `5,960`) and **+46 more
   corpus states** (`295` vs `249`).
3. **False-positive verification & negative-result analysis (C6 / PS §7):**
   An earlier crash on `/goform/ate` (`SIGSEGV:0x3ff32fbc`) was traced with
   `QEMU_STRACE=1` and proved to be an emulation artifact (`uClibc` LinuxThreads
   `libpthread.so.0` calling `clone(CLONE_SIGHAND)` without `CLONE_THREAD` →
   `EINVAL`). Stubbing `pthread_create`/`detach`/`join` in `liboracle.c`
   eliminated the false positive cleanly. In 60 s of pre-auth fuzzing, remaining
   `/goform/` handlers are gated behind `R7WebsSecurityHandler` session cookies;
   oracle firing (`SIGSEGV`, `CMD_INJECTION`, `DOS`), deduplication,
   minimization, and 1-click `repro.sh` are independently verified end-to-end on
   the ARMv7 uClibc Layer-A target (`dummy_parser`, `runs/run_20261202_233820_dummy_parser/`).

## Reproduce

```bash
./run.sh --firmware /path/to/US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin --time 60 --with-afl
cat runs/latest/metrics.json
```
