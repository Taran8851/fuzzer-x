# httpd bring-up status

**Goal (runbook rule):** httpd reaches and returns from its request handler
under qemu-arm. **Current state:** httpd clears *all* init landmines and reaches
its HTTP server accept loop (`webs: Listening for HTTP requests at address
192.168.0.1`). One desock detail remains before mutated requests reach handlers.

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

## Remaining step

After `accept()`, httpd `dup()`s the connection descriptor and reads the
request from the **dup'd** fd, not the one `accept()` returned, so the payload
(served from the slurped-stdin pipe keyed on `g_http_fd`) is not yet delivered
to the exact fd httpd reads. Fix is a desock refinement: track the accepted fd
across `dup`/`dup2`/`fcntl(F_DUPFD)` (or back the listen socket with a
preloaded socketpair whose accepted side carries the payload) so the first read
on the connection yields the mutated request. This is empirical desock tuning,
not a design change — the config seam, oracles and triage are target-agnostic
and already proven on `dummy_parser`.

## Reproduce the current state

```bash
export QEMU_LD_PREFIX=/home/alpha/Downloads/firm_router/firm-x/squashfs-root
AQT=third_party/AFLplusplus/afl-qemu-trace
printf 'GET /goform/getProduct HTTP/1.1\r\n\r\n' | \
  QEMU_STRACE=1 QEMU_SET_ENV="LD_PRELOAD=/lib/liboracle.so,ORACLE_MODE=baseline,ORACLE_DESOCK=1" \
  "$AQT" "$QEMU_LD_PREFIX/bin/httpd" 2>&1 | grep -A2 Listening
```
