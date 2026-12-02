# Problem Statement — Sovereign Vulnerability Discovery in Closed-Source Telecom Firmware

**Event:** Inter IIT Tech Meet 15.0 (Low Prep)
**Submission deadline:** 6 December 2026, EOD

---

## 1. Background & motivation

Telecom edge hardware (home/SOHO routers, ISP CPE, carrier aggregation gear) runs proprietary firmware that is rarely updated and almost always internet-facing. A single pre-auth flaw can be weaponized across millions of units at once (e.g. Meris, VPNFilter botnets). Defenders, national CERTs, and sovereign research teams need to find these flaws first.

The domain defines away the usual toolchain's assumptions:
- **Closed source:** no source, usually no debug symbols, binaries frequently stripped.
- **No silicon at scale:** hardware is scarce, export-controlled, or unavailable in test quantities.
- **Awkward binaries:** uncommon/mixed arches (i386, MIPS, ARM, PowerPC), static or unusual linking against a bespoke libc, custom IPC and wire protocols.
- **Sovereignty:** work must stay on-premises / air-gapped; firmware cannot ship to a commercial cloud fuzzing service.

## 2. The problem

Given only a firmware image of a small device, autonomously carry a target through the full discovery pipeline:
1. **Unpack & map** — extract the image, identify the network-facing attack surface.
2. **Bring to life** — stand up a chosen service/library for execution, without source and without the physical device.
3. **Reach depth** — drive it with inputs that get past the first parser into real processing logic.
4. **Observe richly** — detect defects via oracles stronger than a plain crash.
5. **Triage** — turn raw signals into reproducible, de-duplicated, classified, reachability-assessed findings.

Must run efficiently on a modest, self-contained footprint, and the **core technique must be new**, not a repackaging of existing tools.

## 3. Why existing solutions fall short
- Source-based fuzzers (libFuzzer, AFL++ with compiler instrumentation) need code you don't have.
- Black-box network fuzzers reach only shallow surface state, rarely past the first parser.
- Full-system emulation (QEMU, AFL-QEMU) is slow/brittle: breaks on custom libc, missing peripherals, non-standard boot; throughput collapses.
- Symbolic/concolic execution doesn't scale to real firmware state spaces.
- Manual RE is accurate but far too slow for a fleet.

Even when these crash something, they yield a **raw crash, not a confirmed, de-duplicated, reachable, triaged vulnerability**. The triage gap is where most real effort goes and where most tools stop.

## 4. What you will build (minimum end-to-end chain)
- **Ingest & catalog:** unpack a firmware container, list candidate attack-surface binaries.
- **Harness:** stand up an execution environment for one network-facing service/library, from the image alone.
- **Generate:** structure-aware or coverage-guided inputs that reach meaningful code depth.
- **Observe:** detect at least one defect class beyond a bare segfault (DoS / infinite loop, resource exhaustion, memory corruption, or info leak).
- **Triage:** de-dup by root cause, classify (crash type or CWE), minimize the input, argue attacker-reachability.
- **Report:** a reproducible artifact per finding (minimal input, repro steps, classification).

## 5. Mandatory constraints (C1–C7)
An entry violating any of C1–C7 is out of scope regardless of engineering quality.

| ID | Demands |
| :--- | :--- |
| **C1 — Genuine novelty** | Core approach must be materially new (a harnessing method, execution seam, oracle, or scheduling/triage technique). Wrapping AFL++/honggfuzz/LibFuzzer or a stock emulator with default settings does not qualify. State what is new and why prior art doesn't cover it. |
| **C2 — Better than SOTA** | Pick ≥1 measurable axis (bug depth, coverage per CPU-hour, time to first crash, false-positive rate, reachability precision, or throughput) and show a **quantified** improvement over a named baseline you reproduce on the same targets. A claim with no number and no baseline doesn't count. |
| **C3 — Efficient commodity footprint** | Core loop runs within a defined modest budget: single workstation, **no GPU required for the core loop**, scale-out optional. Report executions/sec, memory use, cost to first finding. A cluster-only solution misses the point. |
| **C4 — Sovereign & offline** | No external/cloud dependency at analysis time; firmware never leaves the local environment. Any LLM must run locally with self-hosted weights, and the system must degrade gracefully without it. |
| **C5 — No source, no silicon** | Firmware image only. Assume no source, no debug symbols, no physical device. Emulation, static analysis, hybrid methods all in scope. |
| **C6 — Evidence over crashes** | A raw crash is not a finding. Each must be reproducible from a pinned minimal input, de-duplicated by root cause, classified, and supported by reachability evidence/argument. Unverified crash spam is penalized. |
| **C7 — Authorized & defensive only** | Work only against provided/authorized images. Outputs feed coordinated disclosure. No live exploitation of third-party devices, no weaponized payloads, no mass scanning. |

## 6. Example target surfaces (representative)
- A structured-data parser inside router firmware (e.g. a JSON or config parser).
- A network management service (SNMP agent, DHCP/DHCPv6 handler, HTTP management interface).
- An internal message/serialization library shared across services.
- Two firmware versions of one component (enables differential / patch-diff analysis).

Concrete examples in this class: MikroTik RouterOS libraries/services, Cisco SNMP processing. **The actual fuzzing target is shared with teams by the organizers on Discord.**

## 7. Deliverables
- **Working prototype:** reproducibility bundle — all source, pinned deps, any local model weights, and one `run.sh` that runs fully offline and regenerates findings from the firmware image.
- **Technical note (2–4 pages):** the novel idea, the architecture, and a baseline-comparison table of measured numbers against **AFL++ (QEMU mode, qemuafl)** on the same target. Include one explicit paragraph on what is novel and why prior art doesn't cover it. Name any LLM used so it can be set up offline.
- **Results:** ≥1 confirmed finding on the provided target with a reproducible PoC; or, if no bug, a rigorous demonstration of a depth/coverage/efficiency advantage over the baseline with negative-result analysis. Finding format: minimal reproducing input as raw bytes, repro script, fault classification (crash type or CWE), short attacker-reachability note.
- **Live demo (~5 min):** the pipeline running on a provided target. A live-metrics dashboard is appreciated but optional.
- **Constraints declaration:** one-page self-certification, one line of evidence per constraint (offline run command, baseline tool + measured number, hardware used).

## 8. Evaluation criteria (weights)
| Criterion | Weight | What judges look for |
| :--- | :--- | :--- |
| Novelty & technical originality | **30%** | A defensibly new core idea, with a clear account of prior art and why it doesn't cover this. |
| Improvement over baseline | **25%** | A reproduced baseline on the same targets and a quantified win on a stated axis. |
| Efficiency on commodity footprint | **15%** | Throughput, memory, cost to first finding within the stated budget, no hidden cluster. |
| Finding quality | **20%** | Reproducible, de-duplicated, classified, reachability-assessed findings, low noise. |
| Engineering & reproducibility | **10%** | Runs offline from the image on judges' hardware, clear instructions, clean artifacts. |

## 9. Bonus & stretch
- Multi-architecture support beyond x86 (ARM or MIPS firmware).
- Automatic cross-version differential / patch-diff rediscovery of a known fix.
- Automated attacker-reachability proof via inter-binary call-graph evidence.
- Automatic CWE classification and CVSS severity scoring.
- Deterministic multi-node scale-out that preserves reproducibility.
- Coordinated-disclosure-ready report generation.

## 10. What will NOT score
- A thin wrapper over an existing fuzzer/emulator with default settings and no new idea.
- Anything requiring source code, debug symbols, or the physical device.
- Any pipeline uploading firmware to cloud or depending on external APIs at analysis time.
- Crash dumps presented as findings without de-dup, classification, or reachability.
- Performance claims with no reproduced baseline and no numbers.

## 11. Logistics (confirmed by organizers)
- **Target pack:** shared on Discord.
- **Hardware:** teams must publish CPU/cores/RAM used; organizers normalize throughput by the declared spec so all teams compare on one scale.
- **Baseline:** AFL++ in QEMU mode (qemuafl), reproduced by each team on the same target.
- **Schedule:** target pack & briefing → build phase → mid-point checkpoint (baseline reproduced + harness live) → final submission → demos & judging.

---

## 12. Organizer clarifications (from briefing notes)

Terse points captured from the briefing; treat as confirming detail on top of the PS above.

- **Target & arch:** an ARM firmware-type binary is provided. **ARMv7 is required**; broader ARM support is a bonus. Only one target is given and that is the one to be used.
- **Execution model:** user-mode execution of the target; the binary uses the libc designed for it (uClibc/busybox, standard ELF). Network-facing daemons, CLI, IPC and other surfaces are in scope.
- **Harness/baseline:** AFL++ on qemuafl (user-mode) drives the target. Baseline is **with respect to the binary, not a particular service**. Report how you benchmarked and baselined AFL++ vs your own solution.
- **Judging binary:** the final judged target is the **stripped** binary (call tables and symbols removed). A fully-symboled variant may be used during development.
- **What counts:** reaching real logic / standing up code paths; non-crash defects are accepted; attacker reachability can be shown as DoS and specific packets. **Weak protocols are not valid findings.** Novelty matters even when bugs are found.
- **Pipeline:** an autonomous pipeline is expected, but as much manual work as wanted is allowed. You may innovate in a single aspect of the pipeline, and may wire in a static analyser. **`run.sh` is the only thing that will be run.**
- **Metrics:** mention the fuzzer machine's specs. CPU time to first finding is noted. Throughput-normalization formula is not fixed — it will be a judged parameter. GPU utilization will be checked. Optimizing QEMU is welcomed. Run an emulated environment of the same binary to identify false positives.
- **Infra:** orchestration and fuzzing run on a central node; local GPUs and worker nodes are present separately. An LLM is not necessary.
- **Reporting:** per-finding elaboration in one report; include the findings you come up with and why. Don't over-focus on results at the expense of generalization — favor coverage over all paths.
- **Checkpoint:** a mid-point checkpoint will be held. **The approach has to be new.**
