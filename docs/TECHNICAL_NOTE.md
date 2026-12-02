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
drive it with the same coverage feedback as the packet.** Each test case is

```
[ cfg_len : 2 bytes BE ][ cfg-control bytes ][ HTTP payload ]
```

The preloaded shim (`liboracle.so`) intercepts every config getter. In **NOVEL**
mode the i-th distinct key lookup is answered from a small candidate table
indexed by a byte of the cfg-control prefix; in **BASELINE** mode the prefix is
ignored and getters return fixed defaults. Because the shim's branch on the
returned value executes inside the instrumented qemu, AFL++'s edge feedback
sees config-dependent coverage and *mutates the config bytes and the packet
jointly* to reach config-gated code. No recording, no symbols, no second
process — the seam is ~20 lines in the getter path.

**Why prior art does not cover this**

| Prior work | What it does with config | Gap we close |
| :-- | :-- | :-- |
| `nvram-faker`, Firmadyne `libnvram` | serve **fixed** values from a store so the daemon boots | config never varies → config-gated paths unreachable |
| Greenhouse (rehosting) | auto-rehosts to make the binary *run* | brings the service up; does not fuzz the config channel |
| EnvFuzz | record-and-replay of the environment (incl. syscalls) | needs a recording; x86-only (E9Patch); we need none and run ARM |

The contribution is a **recording-free, coverage-guided co-fuzzing seam on the
config channel**, realised as an LD_PRELOAD interposer that doubles as the
desock layer and the oracle host.

## 2. Architecture

```
firmware image ──► build.sh ──► liboracle.so (ARM uClibc)  + dummy_parser
                                   │
run.sh ──► fzxtools seeds ──► seeds┤
                                   ▼
   fzxfuzz (LibAFL ForkserverExecutor) ─► afl-qemu-trace (ARM)  ◄─ LD_PRELOAD=liboracle.so
                                   │  edge coverage over {config branch, packet}
                                   ▼
          crashes / hangs ──► fzxtools triage ──► findings/<id>/{min_input.bin, repro.sh, finding.json}
                                                      + fzxtools metrics ─► metrics.json
```

Supporting tools: **`fzxtools scout`** statically parses the stripped ELF
(std-only, no deps) to confirm arch/interp/`DT_NEEDED`, auto-discover the config
channel (29 flagged nvram/Cfm/exec symbols), and cluster `.rodata` into nvram
key families — grounding the shim's config table and the seed/token corpus.
**Structure-aware mutation** uses an AFL-style token dictionary of real endpoint
paths and field names mined from the firmware, merged into havoc so inputs reach
`/goform` handlers faster. **`baseline_afl.sh`** reproduces the mandated stock
AFL++/qemuafl baseline on the same target/shim/seeds for the C2 comparison
(`docs/BASELINE.md`).

`liboracle.so` (single preloaded shim, no `dlsym`, needs only `libc.so.0`) does
four jobs: **(a)** bring-up shims (nvram/Cfm config, `ioctl`/interface answers,
`fork`/`daemon` neutralisation, minimal self-desock); **(b)** the config
co-fuzzing seam; **(c)** oracles — command-injection (taint-tied to the input)
and SIGSEGV/SIGABRT/SIGBUS capture with the **faulting PC** for dedup; **(d)**
one-connection-per-exec desock so the request arrives on stdin.

The engine is **LibAFL** (`fzxfuzz`): a `ForkserverExecutor` driving
`afl-qemu-trace` (ARM user-mode qemu) with a `HitcountsMapObserver` over the
shared coverage map, `MaxMapFeedback` for corpus, and `Crash`/`Timeout`
objectives. BASELINE vs NOVEL differ by exactly one environment variable
(`ORACLE_MODE`) over identical seeds, hardware and coverage — so the measured
contribution of the config seam is fair by construction. The mandated external
SOTA baseline (AFL++/qemuafl) is reproducible from the same vendored
`afl-qemu-trace`.

**Toolchain pin:** LibAFL 0.13.2's observer lookup relies on a stable-
specialization trick in `libafl_bolts::type_eq` that rustc ≳ 1.9x no longer
honors (every `ObserversTuple::get` silently returns `None`). `rust-toolchain.toml`
pins **rustc 1.89.0**, which honors it and still supports the edition-2024
dependencies. `fzxtools` is std-only and builds on any toolchain.

## 3. Measured results (C2 / C3)

Host (declared for throughput normalisation): Intel i7-13650HX, 20 cores,
15 GB RAM, **GPU = 0**. Core loop is single-process user-mode qemu.

*Safety-net target `dummy_parser` (4 seeded defect classes), 30 s/campaign:*

| axis | baseline | novel |
| :-- | --: | --: |
| execs/sec | 1562 | 1558 |
| edges covered | 64 | 67 |
| time-to-first-finding | 4 s | 6 s |
| peak RAM | 7 MB | 7 MB |

Triage collapsed 3 raw crashes → **1 unique finding** (CMD_INJECTION / CWE-78,
minimised to 18 bytes, reproducible from `findings/<id>/repro.sh`). On this
target the two modes match (it has no config-gated paths, by design) — it
validates the *pipeline and triage*, not the seam. The seam's payoff is
measured on `httpd`, whose config-gated handlers are the whole point; see
`HTTPD_BRINGUP.md` for current bring-up state (daemon reaches its HTTP accept
loop under the shim) and the planned baseline-vs-novel coverage comparison.

Reported axes are **bug-class depth, config-gated reachability and
time-to-first-finding**, not raw execs/sec (equal on both sides by design).

## 4. Reproduce

```bash
./run.sh                 # demo on the safety-net target (guaranteed findings)
./run.sh --target httpd   # real target (pending the desock read-fd handoff)
```

Everything is offline after the one-time vendoring of AFL++ and the uClibc
toolchain under `third_party/` (C4).
