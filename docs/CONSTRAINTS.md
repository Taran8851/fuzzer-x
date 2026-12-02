# Constraints Declaration (C1–C7) — self-certification

One line of evidence per mandatory constraint.

| ID | Compliance | Evidence (command / artifact) |
| :-- | :-- | :-- |
| **C1 Genuine novelty** | Recording-free, coverage-guided **co-fuzzing of the nvram/Cfm config channel jointly with the HTTP payload** (control-prefix seam in `oracle/liboracle.c`, `lookup_cfg`). Prior art (nvram-faker/Firmadyne=fixed, Greenhouse=rehost-only, EnvFuzz=record+replay/x86) does not fuzz this channel. | `docs/TECHNICAL_NOTE.md §1`; `grep -n lookup_cfg oracle/liboracle.c` |
| **C2 Better than SOTA** | Engine is LibAFL (`fzxfuzz`); the config seam's contribution is BASELINE (seam off) vs NOVEL (seam on), differing only by `ORACLE_MODE`, same seeds/hardware/coverage. The mandated AFL++/qemuafl SOTA baseline is reproducible from the vendored `afl-qemu-trace`. Axes: bug-class depth, config-gated reachability, time-to-first-finding. | `metrics.json` (campaigns.baseline vs campaigns.novel); `run.sh` |
| **C3 Commodity footprint** | One workstation, user-mode qemu, **GPU = 0**. Demo: ~1560 execs/s, 7 MB peak RAM, TTF 4–6 s. | `metrics.json` (`hardware.gpu=0`, `execs_per_sec`, `peak_ram_mb`, `time_to_first_finding_sec`) |
| **C4 Sovereign & offline** | No network/cloud/API at analysis time; firmware never leaves the host. AFL++ + uClibc toolchain vendored in `third_party/`. Any-LLM: **none used**. | `run.sh` runs with no egress; `third_party/` contains engine + toolchain |
| **C5 No source / no silicon** | Operates on the **stripped** ARMv7 uClibc ELF + extracted rootfs under qemu-arm user-mode; no symbols, no device. | `file bin/httpd` → "stripped"; `readelf -A bin/httpd` → ARMv7/Thumb-2 |
| **C6 Evidence over crashes** | Fresh-process replay, root-cause dedup (oracle tag + faulting PC), built-in delete-chunk minimizer, CWE class, reachability split (network / config-gated / auth), per-finding `repro.sh`. | `findings/<id>/{min_input.bin,repro.sh,finding.json}`, `findings/summary.json` |
| **C7 Authorized & defensive** | Organizer-provided image only; command-injection oracle **swallows** the sink (never executes it); no live third-party testing, no weaponised payloads, no scanning. | `system()`/`popen()`/`execve()` return benign in `oracle/liboracle.c` |

**Licenses:** AFL++/qemuafl Apache-2.0; uClibc toolchain (Buildroot) GPL
toolchain producing unencumbered binaries; project code MIT-compatible.
