# fuzzer_module — Build Runbook (Sovereign Firmware Fuzzer)

**Goal:** a working prototype in ~2 hours, then test it. **One rule: bring-up before downstream.**
If `httpd` won't run under `qemu-arm`, nothing else matters — so prove that first, build the pretty parts last.

Event: Inter IIT Tech Meet 15.0 — Sovereign Vulnerability Discovery in Closed-Source Telecom Firmware.
Target (verified from the extracted image): **Tenda router, ARMv7-A Thumb-2, uClibc, dynamically linked** (`/lib/ld-uClibc.so.0`). Primary fuzz target: `httpd`.

---

## 0. Prereqs (install first — ~15 min)

```bash
# Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# qemu-user for ARM (manual bring-up) + AFL++ with qemuafl (fuzzing)
sudo apt-get install -y qemu-user qemu-user-static build-essential
#   AFL++ (build qemuafl for ARM):  git clone AFLplusplus; make; cd qemu_mode; CPU_TARGET=arm ./build_qemu_support.sh
#   -> produces afl-qemu-trace that emulates ARM

# ARMv7 uClibc toolchain  (NOT glibc arm-linux-gnueabi — it won't load under uClibc)
#   use a buildroot uClibc-ng armv7 toolchain, OR link the shim directly against
#   rootfs/lib/libc.so.0 + rootfs/lib/libdl.so.0.  Match the float ABI:
readelf -A rootfs/bin/httpd | grep -i vfp   # Tag_ABI_VFP_args => hard-float; absent => soft-float
```

Set once:
```bash
export ROOTFS=/home/alpha/Downloads/firm_router/firm-x/squashfs-root
export TARGET=$ROOTFS/bin/httpd
```

---

## 1. Milestone 1 — httpd serves ONE request under qemu-arm  (do first, ~45 min)

Nothing downstream is built until this passes. Start with a **stub** `liboracle.so` (just the shims, no oracles yet).

**Shims `liboracle.c` must provide for bring-up:**
- **Config:** `bcm_nvram_get`, `nvram_get`, `GetValue` (verify 2-arg `GetValue(name,out)` with `objdump -d rootfs/lib/libCfm.so`), `envram_*` → return values from a **hardcoded defaults table** (NOT `RTLD_NEXT` passthrough — the real `libnvram.so` has no backing store and returns NULL).
- **Hardware:** `tpi_*`, `get_link_status`, `libChipApi*` → safe NOP / canned returns, or `httpd` aborts before the HTTP parser.
- **fork():** return `0` so the request handler runs in-process — but **gate it** so startup/daemonization forks are untouched (enable only once the accept loop is reached).
- **Auth:** find the session-check routine and force "authenticated", or `httpd` bounces every fuzz input (see §5). Label any finding behind it **post-auth**.

Build the shim + vendored `libdesock.so` for **ARMv7 uClibc**, drop them in the rootfs, and run:
```bash
cp liboracle.so libdesock.so $ROOTFS/lib/
qemu-arm -L $ROOTFS -E LD_PRELOAD="/lib/libdesock.so:/lib/liboracle.so" $TARGET
#   then from another shell, poke it (libdesock routes the socket to stdin):
#   printf 'GET / HTTP/1.1\r\n\r\n' | qemu-arm -L $ROOTFS -E LD_PRELOAD=... $TARGET
```

**Pass check:** `httpd` reaches and returns from its request handler without crashing on a valid request.
**If not passed by 1:00 → pivot to the dummy target (§7) so you still have a working, testable prototype to demo.**

---

## 2. Milestone 2 — one oracle + full triage  (~25 min)

- Add to `liboracle.c`: native **SIGSEGV/SIGABRT** capture + **CMD_INJECTION** (hook `system`/`popen`/`execve`, flag shell metachars `; | ` $( &&` that appear as a substring of the current input). On trigger: log `[ORACLE:TAG]` + return addresses, `abort()`.
- `src/triage.rs`: fresh-process **replay** on a clean `qemu-arm`, **root-cause dedup** (hash top return addrs / faulting PC), **minimize**, **config-vs-network split**, emit `repro.sh`.

This is the safest 20% of the score (C6) — get it working even on toy crashes.

---

## 3. Milestone 3 — scout + mutator + seeds  (~20 min)

- `src/scout.rs` (host, `goblin` + `capstone`): confirm arch/`PT_INTERP`/`DT_NEEDED`, auto-discover config symbols, cluster `.rodata` strings around `strcmp`/`memcmp` sites (**string-xref clustering, not CFG recovery**).
- `src/mutator.rs` (LibAFL `Mutator`): pin the HTTP structure the parser validates, mutate `/goform` paths, headers, `key=value` fields.
- **Seeds (offline):** generate from `$ROOTFS/webroot_ro/` — the UI's HTML/JS hold the endpoint paths, `/goform` actions, and field names. Do NOT ship random seeds.

---

## 4. Milestone 4 — co-fuzzing seam (C1) + baseline  (~15 min)

- Test case layout: `[ config control prefix (8–16B) | HTTP payload ]`. The prefix steers the shim's `nvram_get`/`GetValue` returns; the rest is the desocketed request. Coverage feedback drives both.
- Wire `executor.rs`: LibAFL `ForkserverExecutor` → `afl-qemu-trace`, `QEMU_LD_PREFIX=$ROOTFS`, `AFL_PRELOAD=/lib/libdesock.so:/lib/liboracle.so`.

---

## 5. The auth gate (the one thing most likely to stall depth)

Tenda `httpd` handlers usually check a session/cookie first. Under emulation there's no session, so inputs die at the check and coverage flatlines — looks like the mutator failing, but the wall is auth.
Fix: either target pre-auth endpoints (`/goform/...` are often pre-auth — confirm here) **or** hook the session-validator to always pass. If stubbed, label findings **post-authentication** in the reachability split.

---

## 6. Run commands

```bash
# Baseline (FAIR: same desock + stubs + seeds + hardware)
./run_fuzzer.sh --mode baseline --target $TARGET --rootfs $ROOTFS \
                --seeds seeds/ --out out_baseline/ --timeout 600

# Novel
./run_fuzzer.sh --mode novel    --target $TARGET --rootfs $ROOTFS \
                --seeds seeds/ --out out_novel/ --timeout 600
```
Report axes: **bug-class depth + config-gated reachability + time-to-first-finding** (not raw execs/sec). `metrics.json`: `execs_per_sec`, `peak_ram_mb`, `time_to_first_finding_sec`, `edges_covered`, and `hardware` (CPU/cores/RAM, `gpu:0`).

---

## 7. Testing with test cases

**Layer A — `test_target/dummy_parser.c` (always works; your safety net + CI).**
A tiny ARM-uClibc binary with 4 seeded bugs, so the pipeline is testable independent of the hard `httpd` bring-up:
1. SIGSEGV on an over-long field, 2. stack/heap OOB via `strcpy`, 3. `system()` call built from input (CMD_INJECTION), 4. `while(1)` on a trigger byte (DoS loop).
```bash
# cross-compile for the target ABI, then:
./run_fuzzer.sh --mode novel --target test_target/dummy_parser --rootfs $ROOTFS \
                --seeds test_target/seeds/ --out out_test/ --timeout 120
```
**Accept if:** `out_test/findings/` contains the seeded classes, each `repro.sh` reproduces on a clean process, duplicates collapse to one folder, and `metrics.json` is well-formed.

**Layer B — real `httpd`.** Same run with `--target $TARGET` and `webroot_ro`-derived seeds; compare `out_baseline` vs `out_novel` equal-time.

---

## 8. Bring-up landmines (check `httpd` if qemu-arm stalls)

- A syscall / `ioctl` `qemu-user` doesn't emulate — hit during **request handling**, not just init.
- Blocking on a `/dev/` node, a shared-memory segment, a thread it can't create, or an IPC reply from `netctrl`.
- **`netctrl` is NOT in this harness** — single-binary emulation fuzzes `httpd`-resident bugs only. `netctrl` is a *separate* harness on its own IPC surface, not a fallback reached through `httpd`.
- uClibc float-ABI / loader mismatch on the injected `.so` — shows up at load time.

If `httpd` bring-up isn't moving, ship Layer A on `dummy_parser` and (time permitting) a second harness on `netctrl` or `dnrd`.

---

## 9. Layout

```
fuzzer_module/
├── Cargo.toml          # libafl, goblin, capstone, sysinfo, clap, serde, nix, libc, cc
├── build.rs            # cross-compiles oracle/liboracle.c (ARMv7 uClibc)
├── run_fuzzer.sh       # --mode baseline|novel entrypoint
├── src/{main,scout,mutator,executor,monitor,triage}.rs
├── oracle/liboracle.c  # NVRAM/Cfm/HW/fork shims + oracles
├── third_party/libdesock/   # vendored MIT, cross-built for ARMv7 uClibc
└── test_target/dummy_parser.c + seeds/
```

Offline (C4): `cargo vendor`; prebuilt uClibc toolchain + `libdesock.so`; verify air-gapped.

---

## 10. Constraints compliance (C1–C7)

One line of evidence per constraint is also the **Constraints Declaration** deliverable (self-certification page).

| ID | How this prototype complies |
| :--- | :--- |
| **C1 — Genuine novelty (30%)** | Recording-free, coverage-guided co-fuzzing of the NVRAM/Cfm **config channel jointly with the network input** (the control-prefix seam, M4). Prior-art account: vs `nvram-faker`/Firmadyne `libnvram` (fixed values, never fuzzed), Greenhouse (rehosts to run, doesn't fuzz the config channel), EnvFuzz (record-and-replay, x86-only E9Patch). |
| **C2 — Better than SOTA (25%)** | Fair **desocked** `qemuafl` baseline on identical seeds/hardware (§6); same `afl-qemu-trace` coverage on both sides. Win measured on **bug-class depth, config-gated reachability, and time-to-first-finding** — not raw execs/sec. |
| **C3 — Commodity footprint (15%)** | Single Linux workstation, **GPU = 0** for the core loop. `metrics.json` reports `execs_per_sec`, `peak_ram_mb`, `time_to_first_finding_sec`, and host CPU/cores/RAM for organizer normalization. |
| **C4 — Sovereign & offline** | `cargo vendor`, prebuilt ARMv7 uClibc toolchain + `libdesock.so`, zero cloud/external APIs; verified air-gapped from `run.sh`. Licenses: AFL++/qemuafl Apache-2.0; LibAFL/goblin/sysinfo/clap/serde/nix Apache-2.0 / MIT; libdesock MIT; Capstone BSD-3-Clause. |
| **C5 — No source, no silicon** | Operates on the **stripped** ARMv7 uClibc ELF + extracted rootfs under `qemu-arm` user-mode. No symbols, no physical device. |
| **C6 — Evidence over crashes (20%)** | Fresh-process replay verification, root-cause dedup (PC/return-addr hash), minimized `min_input.bin`, CWE tag, `repro.sh`, and the **config-vs-network (and pre-/post-auth) reachability split**. |
| **C7 — Authorized & defensive** | Organizer-provided image only; no live third-party testing, no weaponized payloads, no mass scanning. |
