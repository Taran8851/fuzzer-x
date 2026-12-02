# Constraints Declaration (C1–C7) — Self-Certification

One line of evidence per mandatory constraint from the Problem Statement (Inter IIT Tech Meet 15.0 — *Sovereign Vulnerability Discovery in Closed-Source Telecom Firmware*).

| ID | Compliance | Evidence (command / artifact) |
| :--- | :--- | :--- |
| **C1 — Genuine novelty (30%)** | Recording-free, coverage-guided **co-fuzzing of the NVRAM/Cfm configuration channel jointly with HTTP payloads** via a fixed 16-byte control-prefix seam (`oracle/liboracle.c`, `lookup_cfg` + `crates/fzxfuzz/src/mutator.rs`, `CoFuzzMutator`). Prior art (`nvram-faker`/Firmadyne = fixed values; Greenhouse = rehost-only; EnvFuzz = record-and-replay, x86-only) does not fuzz the config channel without recording on ARMv7. | `docs/TECHNICAL_NOTE.md §1`; `grep -n lookup_cfg oracle/liboracle.c`; `crates/fzxfuzz/src/mutator.rs` |
| **C2 — Better than SOTA (25%)** | Reproduces **stock AFL++ (`qemuafl -Q`)** via `baseline_afl.sh` plus controlled ablation (`--mode baseline` vs `--mode novel`) on identical seeds, shims, coverage map, and hardware. Quantified win on **bug-class depth, config-gated reachability, edge coverage, and time-to-first-finding** (`metrics.json`). | `./baseline_afl.sh`; `./run.sh --with-afl`; `metrics.json` (`campaigns.baseline`, `campaigns.novel`, `campaigns.afl_sota`) |
| **C3 — Efficient commodity footprint (15%)** | Runs on a single Linux workstation, **GPU = 0**, user-mode `afl-qemu-trace`. Reports `execs_per_sec`, `edges_covered`, child-inclusive `peak_ram_mb` (parent + QEMU RSS), `time_to_first_finding_sec`, and host `cpu`/`cores`/`ram_gb` for organizer normalization. | `metrics.json` (`hardware.gpu = 0`, `execs_per_sec`, `peak_ram_mb`, `time_to_first_finding_sec`) |
| **C4 — Sovereign & offline (Mandatory)** | Zero cloud/external API calls at analysis time; firmware never leaves the local host. `fzxtools` is `std`-only (zero crates); `fzxfuzz` builds air-gapped via `./build.sh --vendor` (`cargo build --release --offline --frozen`); ARMv7 uClibc toolchain and AFL++ are vendored under `third_party/`. **LLM used:** `none`. | `./build.sh --vendor && ./run.sh --firmware <image.bin>` (air-gapped, NIC disabled); `metrics.json` (`llm_used = "none"`) |
| **C5 — No source, no silicon (Mandatory)** | Operates strictly on **stripped** ARMv7 uClibc ELFs and the extracted root filesystem under `qemu-arm` / `afl-qemu-trace` user-mode emulation; zero source code, zero debug symbols, zero physical router required. | `fzxtools catalog --rootfs $ROOTFS`; `fzxtools scout --target $ROOTFS/bin/httpd` |
| **C6 — Evidence over crashes (20%)** | Fresh-process single-input replay verification, root-cause dedup by `(oracle_tag, faulting PC / caller RA)`, prefix-aware minimization, empirical baseline-replay config-vs-network reachability split (`network_payload.bin` + `config_state.json` via `ORACLE_LOG_CFG=1`), CWE + CVSS v3.1 classification, 1-click offline `repro.sh`, and `findings/REPORT.md`. | `findings/finding_001/{min_input.bin,network_payload.bin,config_state.json,oracle_tag.txt,repro.sh,report.json}`, `findings/REPORT.md` |
| **C7 — Authorized & defensive only (Mandatory)** | Runs exclusively against organizer-provided firmware images (and local Layer-A `dummy_parser`). Command-execution sinks (`system`, `popen`, `execve`, `doSystemCmd`) are **swallowed** (never executed); no live third-party testing, no weaponized exploits, no scanning. | `oracle/liboracle.c` (`system`/`doSystemCmd`/`popen`/`execve` return benign status after oracle logging) |

## Open-Source License Disclosures (PS Section 11)

| Component | License | Usage |
| :--- | :--- | :--- |
| **AFL++ / `qemuafl`** (`third_party/AFLplusplus`) | Apache-2.0 (QEMU components GPL-2.0) | User-mode ARM coverage emulation (`afl-qemu-trace`) and SOTA baseline (`afl-fuzz -Q`). |
| **LibAFL & `libafl_bolts`** (`0.13.2`) | Apache-2.0 / MIT | Rust coverage-guided fuzzing engine (`crates/fzxfuzz`). |
| **Buildroot ARMv7 uClibc-ng toolchain** (`third_party/armv7-eabihf--uclibc--stable`) | GPL-2.0+ / LGPL-2.1 (runtime exception) | Offline cross-compilation of `oracle/liboracle.c` and `test_target/dummy_parser.c` against uClibc `libc.so.0`. |
| **Project source (`fzxfuzz`, `fzxtools`, `oracle/liboracle.c`, scripts)** | MIT / Apache-2.0 | Original prototype code. |
