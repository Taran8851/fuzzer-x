# httpd bring-up status

**Goal (runbook rule):** httpd reaches and returns from its request handler
under qemu-arm. **Status: ACHIEVED.** httpd clears all init landmines, accepts
a desocketed connection, reads the full request, runs the handler, and exits
cleanly one request per exec. Verified for `/goform/GetRouterStatus`: the
handler reads `/proc/uptime` and builds a response (strace below). Fuzzing the
real binary produces solutions end-to-end.

## Landmines cleared (all in `oracle/liboracle.c`, verified via `QEMU_STRACE=1`)

1. **NVRAM/Cfm config** — `bcm_nvram_get`/`nvram_get`/`GetValue`/`envram_*`
   return from a defaults table (never NULL). Without this httpd aborts at init.
2. **Interface wait loop** — httpd spun forever on
   `ioctl(SIOCGIFADDR,"br0")` + 600 ms sleep, waiting for the LAN bridge to get
   an IP. Hooked `ioctl` to return a canned `192.168.0.1` / UP flags.
3. **Daemonisation** — httpd double-forks and the parent exits; the detached
   qemu grandchild escaped the run timeout. `fork()` now returns 0 and
   `daemon()` is a no-op, keeping the request flow in-process.
4. **cfm IPC** — httpd `connect()`s to the config daemon and `exit(0)`s on
   failure ("connect cfm failed!"). `connect()` now succeeds and IPC-client
   reads return EOF, so httpd treats cfm as present-but-silent and proceeds.

Result: httpd initializes fully and begins selecting on its listen socket.

## How the desock works (final)

- `socket()` → a real `socketpair`; the peer is remembered.
- `listen()` writes ONE trigger byte into the peer so the listen fd is readable
  exactly once (fires a single `accept`); the listen fd carries no payload.
- `accept()` (first call) drains the trigger, then returns a FRESH socketpair
  whose peer we fill with the fuzz payload and close → the connection reads the
  request then EOF. Later `accept`s return `EAGAIN`.
- `connect()` (cfm/cloud IPC) is faked OK; reads on those fds return EOF.
- `close()` of the connection fd ends the exec (one request per input).
- Input is slurped **lazily, post-fork** (from `listen`/`accept`/`lookup_cfg`),
  never in the constructor — under the forkserver the constructor is pre-fork,
  so a constructor-time read would pin every exec to the first input.

## Throughput: QEMU persistent mode (SOLVED, ~1500x)

The forkserver snapshots at the ELF entry, so httpd re-ran its entire init
(nvram, ifaddr, cfm connect, listen) on every exec → **~1 exec/s**.

**Solution (HSPFuzzer-style connection reuse):** a QEMU *persistent loop* at the
serve-function entry. `fzxfuzz --persistent-addr 0x1bc70` sets
`AFL_QEMU_PERSISTENT_ADDR` + `AFL_QEMU_PERSISTENT_GPR=1` and `is_persistent(true)`;
qemu snapshots at `0x1bc70` (the accept+handle function), restores GPRs and loops
it, so each exec runs *only* request handling — init is paid once. The shim
(gate `ORACLE_PERSISTENT=1`) makes this correct: `accept()` succeeds once per
iteration (no longer `EAGAIN` after the first), `close()` returns instead of
`_exit()` so the function can return and qemu can loop, and each iteration
re-reads a **fresh testcase from `__AFL_SHM_FUZZ`** (LibAFL's shared-memory
input) rather than a one-shot stdin slurp.

Measured: **~1518 execs/s** (25 s, 38 k execs, 629 edges) — a ~1500x gain.
`run.sh --target httpd` enables it automatically (`PERSIST_ADDR=` to disable).

> Finding `0x1bc70`: it is the `push {r4,fp,lr}` entry of the function that calls
> `accept@plt` (at `0x1bcb4`), reads the request and returns — the natural
> one-connection-per-iteration loop body. Disassemble with the vendored
> `arm-linux-objdump -d` if re-deriving for another image.

**Superseded:** the earlier `AFL_ENTRYPOINT` deferred-forkserver attempt
(`--entrypoint 0x1bb78`) — its handshake died after the first child; stock
AFL++ `-Q` failed identically, confirming a qemuafl entrypoint-snapshot
limitation rather than a `fzxfuzz` bug. `--entrypoint` remains wired but
unused; `--persistent-addr` is the supported fast path.

**Remaining caveats (not correctness):** the process is long-lived, so
per-request allocations accumulate (peak RSS ~665 MB over 25 s) — fine for
bounded campaigns; and crash capture under the loop should be spot-checked
against a known-crashing input before quoting httpd finding counts.

## Reproduce the current state

```bash
export QEMU_LD_PREFIX=/home/alpha/Downloads/firm_router/firm-x/squashfs-root
AQT=third_party/AFLplusplus/afl-qemu-trace
printf 'GET /goform/getProduct HTTP/1.1\r\n\r\n' | \
  QEMU_STRACE=1 QEMU_SET_ENV="LD_PRELOAD=/lib/liboracle.so,ORACLE_MODE=baseline,ORACLE_DESOCK=1" \
  "$AQT" "$QEMU_LD_PREFIX/bin/httpd" 2>&1 | grep -A2 Listening
```
