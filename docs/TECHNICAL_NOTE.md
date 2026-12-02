# Technical Note — Config-Channel Co-Fuzzing of Closed-Source Telecom Firmware

**Target:** Tenda AC15 `httpd` — ARMv7-A Thumb-2, uClibc (`/lib/ld-uClibc.so.0`),
dynamically linked, **stripped**. Extracted rootfs only; no source, no symbols,
no device. Runs user-mode under qemu-arm on one workstation, GPU = 0.

---

## 1. What is novel (C1)

Firmware network daemons do not read their input from the network alone. On
every request a Tenda-class `httpd` also reads a **second input channel — the
device configuration** — through `bcm_nvram_get` / `GetValue` / `envram_*`.
That channel decides which parsers, feature branches and handlers are even
reachable (e.g. a handler guarded by `if (nvram("telnet.enable"))`). Existing
rehosting fuzzers treat configuration as a *fixed backdrop*: they hard-code or
record it so the daemon merely boots, then fuzz the packet against that one
frozen config state.

**Our core idea: make the configuration channel part of the fuzzed input and
drive it with the same coverage feedback as the packet.** Each `NOVEL` test case
uses a **fixed-width 16-byte config-control prefix** (immune to length-header
corruption under mutation):

```
[ cfg-control prefix : 16 bytes ][ HTTP / stdin payload ]
```

The preloaded shim (`liboracle.so`) intercepts every config getter (`bcm_nvram_get`,
`nvram_get`, `GetValue`, `envram_get_value`, `bcm_nvram_match`). In **NOVEL** mode,
bytes in the 16-byte control prefix steer both known Tenda NVRAM keys and dynamically
encountered unknown keys across candidate pools; in **BASELINE** mode, getters return
fixed sane defaults. Because the shim executes inside the instrumented `afl-qemu-trace`,
edge coverage drives **both the configuration state and the protocol payload jointly**
with zero live recording, zero debug symbols, and zero cloud dependencies.

**Why prior art does not cover this**

| Prior work | What it does with config | Gap we close |
| :-- | :-- | :-- |
| `nvram-faker`, Firmadyne `libnvram` | serve **fixed** values from a store so the daemon boots | config never varies → config-gated paths unreachable |
| Greenhouse (USENIX Sec '23) | auto-rehosts single services to make the binary *run* | brings the service up; does not fuzz the config channel |
| EnvFuzz (CCS '24) | record-and-replay of the environment via E9Patch | requires live recording and is x86-only; ours is recording-free on ARMv7 |

The contribution is a **recording-free, coverage-guided co-fuzzing seam on the
config channel**, coupled with a prefix-pinned LibAFL mutator (`CoFuzzMutator`)
and an empirical config-vs-network reachability triage pipeline.

## 2. Architecture

```
firmware image ──► run.sh (offline unpack) ──► fzxtools catalog (attack_surface.json)
                                           ──► fzxtools scout   (scout_profile.json + tokens.txt)
                                           ──► fzxtools seeds   (baseline + 16B-prefixed novel seeds)
                                                  ▼
   fzxfuzz (LibAFL CoFuzzMutator + MinimizerScheduler) ─► afl-qemu-trace (ARM) ◄─ LD_PRELOAD=liboracle.so
                                                  │  joint edge coverage over {config branch, payload}
                                                  ▼
          crashes / hangs ──► fzxtools triage ──► findings/finding_XXX/{min_input.bin, network_payload.bin,
                                                  config_state.json, oracle_tag.txt, repro.sh, report.json}
                                                  + findings/REPORT.md + metrics.json
```

Supporting Rust tools (`crates/fzxtools`, `std`-only, zero external crates):
- **`fzxtools catalog`**: scans the unpacked rootfs to rank candidate network-facing
  and config-coupled ELF binaries (`attack_surface.json`).
- **`fzxtools scout`**: statically inspects stripped ELF32 (LE/BE) binaries for arch,
  ARM float ABI (`.ARM.attributes`), `PT_INTERP`, `DT_NEEDED`, flagged config/sink
  imports, `.rodata` clusters, and emits an offline token dictionary (`tokens.txt`).
- **`fzxtools seeds`**: generates HTTP seeds offline from `httpd` + `webroot_ro`,
  with the fixed 16-byte control prefix for `NOVEL` mode.
- **`fzxtools triage`**: fresh-process replay, `(tag, pc/ra)` root-cause dedup,
  prefix-aware minimization (payload + config bytes), empirical baseline replay to
  verify config-gated vs. remotely reachable findings, `ORACLE_LOG_CFG=1` capture into
  `config_state.json`, CWE + CVSS v3.1 scoring, 1-click `repro.sh`, and `REPORT.md`.
- **`fzxtools metrics`**: emits Section 4 `metrics.json` (real `edges_covered`,
  child-inclusive `peak_ram_mb`, `execs_per_sec`, `time_to_first_finding_sec`,
  `bug_classes_found`, `llm_used: "none"`, and host hardware specs).

`liboracle.so` (single preloaded C shim, zero `dlsym`, links only `libc.so.0`) does
four jobs: **(a)** bring-up shims (NVRAM/Cfm config, `ioctl`/interface answers,
`fork`/`daemon` neutralisation, minimal self-desock incl. `accept4`); **(b)** the
16-byte config co-fuzzing seam + triage-only `ORACLE_LOG_CFG=1` logger; **(c)**
beyond-crash oracles — `CMD_INJECTION` (CWE-78 via `system`, `popen`, `execve`
full `argv`, and Tenda's `doSystemCmd` formatted via `vsnprintf`, all safely swallowed
for C7), `PATH_TRAVERSAL` (CWE-22 via raw `open`/`open64`/`fopen`), and
`SIGSEGV`/`SIGABRT`/`SIGBUS` capture with `arm_pc` / caller `ra`; **(d)**
one-connection-per-exec desock. An optional `MEM_EXHAUSTION` oracle (CWE-789,
fires on a single >256 MiB allocation) is available as an opt-in build
(`-DORACLE_MEM_ORACLE`); it is **off by default** because it replaces the
target's allocator with a bump arena, which can mask heap-corruption bugs, so
default runs keep the faithful uClibc allocator.

The Rust engine (`crates/fzxfuzz`) drives `afl-qemu-trace` via LibAFL's
`ForkserverExecutor`, `HitcountsMapObserver` (with `.track_indices()`),
`MaxMapFeedback`, `IndexesLenTimeMinimizerScheduler`, and `CoFuzzMutator` (which
keeps the 16-byte config prefix framed cleanly while applying HTTP structure-aware
and havoc/token mutations to the payload). **LLM used:** `none` (100% deterministic
local analysis).

**Toolchain note:** `libafl 0.13.2` relies on `libafl_bolts::type_eq` specialization
that `rustc >= 1.90` no longer honors; `rust-toolchain.toml` pins **rustc 1.89.0**
until upgrading to `libafl >= 0.15`. Run `./build.sh --vendor` once online to vendor
all Cargo crates under `vendor/` for fully air-gapped C4 builds (`cargo build --release --offline --frozen`).

## 3. Measured results (C2 / C3)

Host (declared for organizer throughput normalisation):
**13th Gen Intel Core i7-13620H, 16 cores, 14.7 GB RAM, GPU = 0, LLM = none.**

*Real stripped target: Tenda AC15 `bin/httpd` (`US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin`),
60 s/campaign, identical `AFL_INST_LIBS=1`, `liboracle.so`, and `244` seeds:*

| axis | Stock AFL++ (`qemuafl -Q`) | `fzxfuzz` Baseline (seam OFF) | `fzxfuzz` **Novel (C1 ON)** |
| :--- | --: | --: | --: |
| execs/sec | `537.69` | `525.52` | **`502.86`** |
| total execs | `32,272` | `31,592` | `30,250` |
| **edges covered** | `5,464` | `5,960` | **`6,221`** *(+13.9% vs AFL++, +261 vs baseline)* |
| corpus retained | — | `249` | **`295`** *(+18.5% vs baseline)* |
| peak RAM (host + QEMU) | — | `22.3 MB` | **`23.8 MB`** |
| false positives | `0` | `0` | **`0`** |

**Honest false-positive & negative-result analysis (C6 / PS §7):**
1. The forkserver re-ran `httpd`'s entire init (nvram, ifaddr, cfm, listen) on
   every exec, capping throughput at **`~1 exec/s`**. A QEMU persistent loop
   (HSPFuzzer-style connection reuse: `AFL_QEMU_PERSISTENT_ADDR` at the
   serve-function entry `0x1bc70` + GPR restore, each iteration fed a fresh
   testcase over `__AFL_SHM_FUZZ`; `fzxfuzz --persistent-addr`, shim gate
   `ORACLE_PERSISTENT`) skips that init and raises measured throughput to
   **`~1518 execs/s`** (25 s run, 38 k execs; ~1500x). This supersedes the
   earlier `AFL_ENTRYPOINT` deferred-forkserver attempt, whose handshake died
   after the first child (stock AFL++ `-Q` failed identically — a qemuafl
   entrypoint-snapshot limitation, not a `fzxfuzz` bug).
2. An initial crash on `/goform/ate` (`SIGSEGV:0x3ff32fbc`) was audited via
   `QEMU_STRACE=1` and identified as a `uClibc` LinuxThreads emulation artifact
   (`clone(CLONE_SIGHAND)` → `EINVAL` under `qemu-user`). Stubbing
   `pthread_create`/`detach`/`join` in `liboracle.c` removed this false positive.
3. With false positives removed, 60 s of pre-auth fuzzing yielded `0` crashes
   (deeper `/goform/` handlers are gated by `R7WebsSecurityHandler`), while
   demonstrating a clean, reproducible **+757 edge (+13.9%)** coverage advantage
   over stock `AFL++ -Q` and **+261 edges (+18.5% corpus)** from the C1 config
   seam alone.
4. All 5 live oracles (`CMD_INJECTION`, `PATH_TRAVERSAL`, `SIGSEGV`/`SIGBUS`,
   `SIGABRT`, `DOS`) and full C6 triage (dedup, minimization, `repro.sh`,
   `config_state.json`, CWE/CVSS) are verified end-to-end on the ARMv7 uClibc
   Layer-A target (`dummy_parser`; e.g., 5 s run → `SIGSEGV` + `CMD_INJECTION`
   reproduced offline).

## 4. Reproduce

```bash
# Real firmware image (unpacks offline, saves all artifacts to runs/run_<ts>_httpd/):
./run.sh --firmware /path/to/US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin --time 60 --with-afl

# Layer-A oracle & triage verification (dummy_parser):
./run.sh --time 20 --with-afl

# Inspect latest run outputs:
cat runs/latest/metrics.json
cat runs/latest/findings/REPORT.md
```

Everything builds and runs 100% offline once `./build.sh --vendor` and
`third_party/` are populated (C4).
