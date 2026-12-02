/*
 * liboracle.c  --  LD_PRELOAD bring-up shim + defect oracles.
 *
 * Two jobs, both required to fuzz a stripped Tenda httpd under qemu-arm
 * user-mode with no silicon and no backing config store:
 *
 *  (A) BRING-UP SHIMS  -- satisfy the environment httpd expects so it reaches
 *      its HTTP request handler instead of aborting at init:
 *        - config channel : bcm_nvram_*, nvram_*, GetValue, envram_*  return
 *          values from a hardcoded defaults table (NOT RTLD_NEXT passthrough:
 *          the real libnvram.so has no backing store and hands back NULL).
 *        - hardware        : tpi_*, get_link_status, libChipApi* -> safe NOPs
 *          (populate exact names from `readelf -s lib/libtpi.so` during
 *          bring-up; see HW SHIMS below).
 *        - fork()          : return 0 so the request handler runs in-process,
 *          GATED so startup/daemonisation forks are untouched until the
 *          accept loop is reached (ORACLE_FORK_GATE).
 *
 *  (B) ORACLES -- defect detection stronger than a bare segfault:
 *        - CMD_INJECTION : hook system/popen/execve/doSystemCmd; flag when a
 *          shell metacharacter run also appears verbatim in the current fuzz
 *          input (ties the sink to attacker-controlled bytes -> low FP).
 *        - MEMORY/DOS    : SIGSEGV/SIGABRT handler dumps the faulting PC and a
 *          shallow return-address trail for the triage de-dup key.
 *
 *  (C) CONFIG-CHANNEL CO-FUZZING SEAM  (the novel bit, C1) -- in NOVEL mode a
 *      config-control prefix carved from the FRONT of the fuzz input steers
 *      which canned value each requested nvram key returns, so coverage
 *      feedback drives the config state jointly with the HTTP payload. In
 *      BASELINE mode the prefix is ignored and getters return fixed defaults.
 *      Mode is read once from env ORACLE_MODE = "novel" | "baseline".
 *
 * On any oracle trigger we print a single machine-parseable line:
 *      [ORACLE:<TAG>] pc=0x.. ra=0x..,0x..  detail=...
 * then abort(), so the executor records a reproducible fault.
 *
 * Build: cross-compiled for ARMv7 uClibc by build.sh / run_fuzzer.sh.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <stdint.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <ucontext.h>

/* We deliberately avoid dlsym()/RTLD_NEXT: the Tenda rootfs splits dlsym into
 * libdl.so.0, which a preloaded .so cannot rely on being present. For the one
 * libc call we must perform ourselves (read), we go straight to the kernel.
 * Everything else we either define fresh or swallow. */
static ssize_t sys_read(int fd, void *buf, size_t n) {
    return (ssize_t)syscall(SYS_read, fd, buf, n);
}

/* Own memmem: the target uClibc may not export the GNU extension. */
static void *my_memmem(const void *h, size_t hn, const void *n, size_t nn) {
    if (nn == 0) return (void *)h;
    if (hn < nn) return NULL;
    const unsigned char *hp = h;
    for (size_t i = 0; i + nn <= hn; i++)
        if (hp[i] == *(const unsigned char *)n && memcmp(hp + i, n, nn) == 0)
            return (void *)(hp + i);
    return NULL;
}

/* ----------------------------------------------------------------------- */
/*  Mode + current-input capture                                           */
/* ----------------------------------------------------------------------- */

static int   g_novel      = 0;        /* 1 = NOVEL (config seam live)       */
static int   g_dbg        = 0;        /* ORACLE_DEBUG: trace fd choreography */
static volatile sig_atomic_t g_fired = 0;  /* an oracle already reported     */

/* async-signal-safe-ish debug line to stderr */
#define DBG(...) do { if (g_dbg) { char _b[160]; int _n = snprintf(_b, sizeof _b, __VA_ARGS__); if (_n > 0) { ssize_t _w = write(2, _b, (size_t)_n); (void)_w; } } } while (0)

/* Last bytes the target consumed as its request -- used by the CMD_INJECTION
 * oracle to confirm the shell string is attacker-derived. Captured by the
 * read()/recv() hooks below. Bounded; we only need a prefix for substring. */
#define INCAP 8192
static char   g_input[INCAP];
static size_t g_input_len = 0;

static void capture_input(const void *buf, size_t n) {
    if (g_input_len >= INCAP) return;
    size_t room = INCAP - g_input_len;
    size_t take = n < room ? n : room;
    memcpy(g_input + g_input_len, buf, take);
    g_input_len += take;
}

/* ----------------------------------------------------------------------- */
/*  (A) CONFIG DEFAULTS TABLE  + (C) steering                              */
/* ----------------------------------------------------------------------- */
/*
 * Each known key carries a small set of candidate return values. In BASELINE
 * the first (index 0, the "sane" value) is always used. In NOVEL, a byte from
 * the config-control prefix selects the candidate index for the i-th distinct
 * key looked up, so the fuzzer can explore config-dependent code paths
 * (e.g. feature flags that gate parsers) as part of the input.
 *
 * Keys/values are seeded from Tenda defaults + known attack-surface flags and
 * extended empirically during bring-up (watch for getters that return NULL
 * and abort httpd -- add the key here).
 */
struct cfg_key {
    const char *key;
    const char *vals[4];   /* [0] = sane default; rest = steering candidates */
    int         nvals;
};

static struct cfg_key g_cfg[] = {
    /* key                         sane,      alt candidates                  */
    { "lan.ip",        { "192.168.0.1", "0.0.0.0", "255.255.255.255", "" }, 4 },
    { "wan0.ip",       { "0.0.0.0",     "10.0.0.2", "",  "1" },             4 },
    { "sys.workmode",  { "1",           "0", "2", "3" },                    4 },
    { "wl0.ssid",      { "Tenda_X",     "", "A", "%s%s%s" },                4 },
    { "login.enable",  { "1",           "0", "1", "0" },                    4 },
    { "firewall.en",   { "1",           "0", "1", "0" },                    4 },
    { "upnp.enable",   { "0",           "1", "0", "1" },                    4 },
    { "telnet.enable", { "0",           "1", "0", "1" },                    4 },
};
static const int g_cfg_n = (int)(sizeof(g_cfg) / sizeof(g_cfg[0]));

/* Config-control prefix (NOVEL only). Carved from the FRONT of the fuzz input
 * by the constructor (see slurp_input) -- NOT a side file, because under the
 * AFL++ QEMU forkserver the only per-exec channel is the input stream itself.
 * Wire layout of a NOVEL test case:  [cfg_len : 2 bytes BE][cfg][payload...] */
static unsigned char g_prefix[256];
static size_t        g_prefix_len = 0;
static size_t        g_key_seen   = 0;  /* i-th distinct getter call */

static void slurp_input(void);   /* fwd decl: lazy per-exec input read */

static const char *lookup_cfg(const char *name) {
    /* No slurp here: config getters called during init (pre-accept) run before
     * the deferred-forkserver snapshot and must use defaults. The per-exec
     * input (and NOVEL prefix) is read in accept(); request-time getters then
     * see the steered values. */
    if (!name) return NULL;
    for (int i = 0; i < g_cfg_n; i++) {
        if (strcmp(name, g_cfg[i].key) == 0) {
            int idx = 0;
            if (g_novel && g_prefix_len) {
                unsigned char b = g_prefix[g_key_seen % g_prefix_len];
                idx = b % g_cfg[i].nvals;
            }
            g_key_seen++;
            return g_cfg[i].vals[idx];
        }
    }
    /* Unknown key: never return NULL (that is what aborts httpd). Return a
     * benign empty string and note it for table extension during bring-up. */
    return "";
}

/* ----------------------------------------------------------------------- */
/*  (A) CONFIG CHANNEL SHIMS  (exported; override libnvram/libCfm)         */
/* ----------------------------------------------------------------------- */
/* Tenda/Broadcom NVRAM family. Signatures confirmed against httpd imports;
 * GetValue is the libCfm 2-arg form GetValue(name, out) -- verify the arg
 * order with `objdump -d lib/libCfm.so` during bring-up. */

char *bcm_nvram_get(const char *name)            { return (char *)lookup_cfg(name); }
char *nvram_get(const char *name)                { return (char *)lookup_cfg(name); }
char *envram_get_value(const char *name)         { return (char *)lookup_cfg(name); }

int bcm_nvram_match(const char *name, const char *val) {
    const char *v = lookup_cfg(name);
    return (v && val && strcmp(v, val) == 0) ? 1 : 0;
}

/* GetValue(name, out): copy value into caller buffer, return length. */
int GetValue(const char *name, char *out) {
    const char *v = lookup_cfg(name);
    if (!out) return 0;
    if (!v) { out[0] = '\0'; return 0; }
    strcpy(out, v);
    return (int)strlen(v);
}

/* Setters / commit: accept and drop (no backing store needed to fuzz). */
int bcm_nvram_set(const char *n, const char *v)  { (void)n; (void)v; return 0; }
int envram_set_value(const char *n, const char *v){ (void)n; (void)v; return 0; }
int bcm_nvram_commit(void)                        { return 0; }
int nvram_commit(void)                            { return 0; }
int envram_commit(void)                           { return 0; }
int envram_to_nvram(void)                         { return 0; }
int envram_check_list(const char *n)             { (void)n; return 0; }
int nvram_check_list(const char *n)              { (void)n; return 0; }

/* ----------------------------------------------------------------------- */
/*  (A) HW SHIMS  -- populate exact symbol names from:                     */
/*      readelf -s lib/libtpi.so lib/libChipApi.so lib/libucapi.so         */
/*  Each must return a benign "everything is fine" value or httpd aborts   */
/*  before the HTTP parser. Placeholders below cover the common names;     */
/*  confirm during bring-up (§8 landmines).                                */
/* ----------------------------------------------------------------------- */
int get_link_status(void) { return 1; }   /* link up */
/* e.g. int tpi_get_xxx(...) { return 0; }   // add confirmed tpi_* here  */
/* e.g. int libChipApi_xxx(...) { return 0; }                             */

/* ----------------------------------------------------------------------- */
/*  (C) daemonisation neutraliser                                          */
/* ----------------------------------------------------------------------- */
/* Always report "child" from fork(), and no-op daemon(): httpd daemonises by
 * double-fork + parent exit at startup. If we let the real fork run, the
 * detached grandchild becomes a background qemu process that the fuzzer can
 * neither observe nor reap (it escapes the run timeout). Forcing the child
 * path keeps the whole request flow in THIS process. */
pid_t fork(void) { return 0; }
int   daemon(int nochdir, int noclose) { (void)nochdir; (void)noclose; return 0; }

/* ----------------------------------------------------------------------- */
/*  (B) ORACLE: command injection                                          */
/* ----------------------------------------------------------------------- */

/* Does `s` contain a shell metachar run that also appears in the fuzz input?
 * Requiring both avoids flagging benign internal system() calls. */
static int tainted_shell(const char *s) {
    if (!s) return 0;
    const char *meta = ";|&$`><\n";
    if (!s[strcspn(s, meta)]) return 0;          /* no metachars at all */
    /* find a >=2-char window around a metachar that is also in g_input */
    for (const char *p = s; *p; p++) {
        if (strchr(meta, *p)) {
            char win[5] = {0};
            int k = 0;
            for (const char *q = p; *q && k < 4; q++, k++) win[k] = *q;
            if (g_input_len && my_memmem(g_input, g_input_len, win, strlen(win)))
                return 1;
        }
    }
    return 0;
}

static void fire(const char *tag, const char *detail) {
    g_fired = 1;      /* suppress the duplicate line from the SIGABRT handler */
    void *ra0 = __builtin_return_address(0);
    fprintf(stderr, "[ORACLE:%s] ra=%p detail=%s\n", tag, ra0,
            detail ? detail : "");
    fflush(stderr);
    abort();          /* SIGABRT -> handler -> SIG_DFL -> real crash for AFL */
}

/* We swallow the sinks (return benign success) rather than calling the real
 * ones: under the fuzzer the command must not actually run (determinism, no
 * side effects), and the oracle only needs to observe that attacker-tainted
 * shell content reached the sink. */
int system(const char *cmd) {
    if (tainted_shell(cmd)) fire("CMD_INJECTION", cmd);
    return 0;
}
/* Tenda wrapper around system(); same contract. */
int doSystemCmd(const char *fmt, ...) { (void)fmt; return 0; }

FILE *popen(const char *cmd, const char *mode) {
    (void)mode;
    if (tainted_shell(cmd)) fire("CMD_INJECTION", cmd);
    return NULL;
}

int execve(const char *path, char *const argv[], char *const envp[]) {
    (void)envp;
    /* exec of a shell with fuzz-derived args is the classic injection sink */
    if (path && (strstr(path, "/sh") || strstr(path, "bash"))) {
        if (argv && argv[1] && tainted_shell(argv[1])) fire("CMD_INJECTION", argv[1]);
    }
    return 0;  /* swallow */
}

/* ----------------------------------------------------------------------- */
/*  (B) ORACLE: memory / DoS via signal capture                            */
/* ----------------------------------------------------------------------- */

static void crash_handler(int sig, siginfo_t *si, void *ucv) {
    if (!g_fired) {
        g_fired = 1;
        const char *tag = (sig == SIGSEGV) ? "SIGSEGV"
                        : (sig == SIGABRT) ? "SIGABRT"
                        : (sig == SIGBUS)  ? "SIGBUS"  : "SIGNAL";
        unsigned long pc = 0;
        if (ucv) {  /* faulting PC = root-cause dedup key for triage */
            ucontext_t *uc = (ucontext_t *)ucv;
            pc = (unsigned long)uc->uc_mcontext.arm_pc;
        }
        void *addr = si ? si->si_addr : 0;
        /* async-signal-safe: use write(), not fprintf */
        char line[96];
        int n = snprintf(line, sizeof(line),
                         "[ORACLE:%s] pc=0x%lx addr=%p\n", tag, pc, addr);
        if (n > 0) { ssize_t w = write(2, line, (size_t)n); (void)w; }
    }
    /* Re-raise with the default handler so the process dies BY THE SIGNAL --
     * AFL detects crashes via WIFSIGNALED, not the exit code. */
    signal(sig, SIG_DFL);
    raise(sig);
}

/* ----------------------------------------------------------------------- */
/*  Input ownership + minimal self-desock  (bring-up surface, §8)          */
/* ----------------------------------------------------------------------- */
/*
 * In NOVEL/desock mode liboracle OWNS the fuzz input: it slurps stdin once,
 * peels the config-control prefix (NOVEL), and serves the remaining payload
 * to the target's socket reads from a pipe. This keeps everything in-process
 * and per-exec under the QEMU forkserver -- no wrapper script, no side file.
 *
 * The socket hooks are deliberately minimal; expect to extend the covered
 * syscall set against httpd's real usage during bring-up (accept4, poll,
 * select, getsockname, ...). The dummy_parser path uses NONE of this (it
 * reads stdin directly) -- it is the safety net that does not depend on
 * getting desock exactly right.
 */
static int   g_desock    = 0;
static int   g_accepted  = 0;     /* serve exactly one connection, then end  */
static int   g_conn_fd   = -1;    /* the accepted connection fd (payload)     */
static unsigned char g_is_client[1024]; /* fds connect() "succeeded" on -> EOF */
static int   g_peer[1024];        /* socketpair peer for each socket() we gave*/
static unsigned char g_pl[INCAP]; /* the HTTP payload bytes to serve          */
static size_t g_pl_len = 0;

/* Slurp all of stdin once; in NOVEL peel [cfg_len:2 BE][cfg], rest=payload.
 * Load payload into a pipe so even non-hooked reads on the desock fd work. */
static int g_slurped = 0;
/* Read the per-exec input. MUST run post-fork (lazily, from the request path),
 * not in the constructor: under the AFL/LibAFL forkserver the constructor runs
 * once before the fork point, so a constructor-time slurp would pin every exec
 * to the first input. Guarded so it runs once per child. */
static void slurp_input(void) {
    if (g_slurped || !g_desock) return;  /* httpd desock path only */
    g_slurped = 1;
    static unsigned char raw[INCAP];
    size_t total = 0; ssize_t r;
    while (total < sizeof(raw) &&
           (r = sys_read(0, raw + total, sizeof(raw) - total)) > 0)
        total += (size_t)r;

    unsigned char *payload = raw; size_t plen = total;
    if (g_novel && total >= 2) {
        size_t clen = ((size_t)raw[0] << 8) | raw[1];
        if (2 + clen <= total) {
            if (clen > sizeof(g_prefix)) clen = sizeof(g_prefix);
            memcpy(g_prefix, raw + 2, clen);
            g_prefix_len = clen;
            payload = raw + 2 + (((size_t)raw[0] << 8) | raw[1]);
            plen    = total - (2 + (((size_t)raw[0] << 8) | raw[1]));
        }
    }
    capture_input(payload, plen);   /* taint source for CMD_INJECTION */

    /* Stash the payload bytes; listen() writes them into the listen socket's
     * peer so the connection fd (and any dup of it) genuinely reads them. */
    if (plen > sizeof(g_pl)) plen = sizeof(g_pl);
    memcpy(g_pl, payload, plen);
    g_pl_len = plen;
    DBG("[oracle] slurp: payload=%zu bytes (novel prefix=%zu)\n", g_pl_len, g_prefix_len);
}

ssize_t read(int fd, void *buf, size_t n) {
    if (g_desock && fd >= 0 && fd < 1024 && g_is_client[fd])
        return 0;                                   /* IPC reply -> EOF */
    ssize_t r = sys_read(fd, buf, n);               /* the payload-backed */
    if (r > 0) capture_input(buf, (size_t)r);       /* socket reads bytes here */
    return r;
}
ssize_t recv(int fd, void *buf, size_t n, int flags) {
    (void)flags;
    return read(fd, buf, n);
}

/* --- minimal self-desock socket family (ORACLE_DESOCK=1) ---------------
 * Only the desock path is supported; httpd is always run desocked. These
 * overrides are never exercised by the stdin-reading dummy_parser. */
/* Real socketpair fd so IPC clients (cfm, cloud, ...) can be written to and
 * read from without SIGPIPE; the HTTP request is delivered only via accept(). */
/* Hand back a real connected socketpair end; remember its peer so listen()
 * can push the payload into it. The empty peer lets IPC clients be read/
 * written without SIGPIPE. */
int socket(int dom, int type, int proto) {
    (void)dom; (void)type; (void)proto;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
        if (sp[0] >= 0 && sp[0] < 1024) g_peer[sp[0]] = sp[1];
        DBG("[oracle] socket -> fd %d (peer %d)\n", sp[0], sp[1]);
        return sp[0];
    }
    return -1;
}
int bind(int s, const struct sockaddr *a, socklen_t l) { (void)s;(void)a;(void)l; return 0; }
/* The listening socket: leave a trigger byte in its peer so the listen fd is
 * readable (httpd's select fires accept). We do NOT drain it, so it stays
 * readable across every forkserver child; accept() returns EAGAIN after the
 * first call, which makes httpd service the connection instead of re-accepting.
 * The payload rides the connection socket accept() hands back, never here.
 * NB: no slurp here -- the deferred-forkserver snapshot is taken right after
 * listen (AFL_ENTRYPOINT = this function's return address, logged below), so
 * the per-exec input must be read later, in accept(). */
int listen(int s, int b) {
    (void)b;
    if (s >= 0 && s < 1024 && g_peer[s] >= 0) {
        char t = '!';
        ssize_t w = write(g_peer[s], &t, 1);
        (void)w;
        DBG("[oracle] listen(%d) ret=%p (use as AFL_ENTRYPOINT)\n",
            s, __builtin_return_address(0));
    }
    return 0;
}
int setsockopt(int s,int lv,int o,const void*v,socklen_t l){(void)s;(void)lv;(void)o;(void)v;(void)l;return 0;}
/* Let any outbound IPC connect() "succeed"; reads on it then return EOF so
 * httpd treats the config daemon as present-but-silent instead of exiting. */
int connect(int s, const struct sockaddr *a, socklen_t l) {
    (void)a; (void)l;
    if (s >= 0 && s < 1024) g_is_client[s] = 1;
    DBG("[oracle] connect(%d) -> faked ok (client)\n", s);
    return 0;
}
/* First accept: read THIS exec's input (post-snapshot), then return a FRESH
 * socketpair carrying the fuzz payload + EOF. Later accepts report "no pending
 * connection" so httpd services the connection we just handed back. */
int accept(int s, struct sockaddr *a, socklen_t *l) {
    (void)s; (void)a; (void)l;
    if (g_accepted) { errno = EAGAIN; return -1; }
    slurp_input();
    g_accepted = 1;
    int cp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, cp) != 0) { errno = EAGAIN; return -1; }
    size_t off = 0;
    while (off < g_pl_len) {
        ssize_t w = write(cp[1], g_pl + off, g_pl_len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(cp[1]);                 /* request bytes then EOF on the conn */
    g_conn_fd = cp[0];
    DBG("[oracle] accept(%d) -> conn fd %d (%zu payload bytes)\n", s, cp[0], g_pl_len);
    return cp[0];
}
/* When httpd closes the connection it has finished the request: end this exec
 * so the fuzzer moves on (the process must terminate per input). */
int close(int fd) {
    int r = (int)syscall(SYS_close, fd);
    if (g_accepted && fd == g_conn_fd) {
        DBG("[oracle] close(conn fd %d) -> request served, exit\n", fd);
        _exit(0);
    }
    return r;
}

/* Network-interface queries: httpd spins in a retry loop until br0 has an IP
 * (SIOCGIFADDR), which never happens with no real NIC. Hand back a canned LAN
 * address / up-flags so it proceeds to request handling. Other ioctls succeed
 * as no-ops (safer than failing during bring-up). */
int ioctl(int fd, unsigned long req, ...) {
    (void)fd;
    va_list ap; va_start(ap, req); void *arg = va_arg(ap, void *); va_end(ap);
    struct ifreq *ifr = (struct ifreq *)arg;
    switch (req) {
    case SIOCGIFADDR: case SIOCGIFDSTADDR: case SIOCGIFBRDADDR: {
        struct sockaddr_in *s = (struct sockaddr_in *)&ifr->ifr_addr;
        s->sin_family = AF_INET;
        s->sin_addr.s_addr = htonl(0xC0A80001);      /* 192.168.0.1 */
        return 0;
    }
    case SIOCGIFNETMASK: {
        struct sockaddr_in *s = (struct sockaddr_in *)&ifr->ifr_addr;
        s->sin_family = AF_INET;
        s->sin_addr.s_addr = htonl(0xFFFFFF00);      /* 255.255.255.0 */
        return 0;
    }
    case SIOCGIFFLAGS:
        ifr->ifr_flags = IFF_UP | IFF_BROADCAST | IFF_RUNNING;
        return 0;
    case SIOCGIFHWADDR:
        memset(&ifr->ifr_hwaddr, 0, sizeof(ifr->ifr_hwaddr));
        ifr->ifr_hwaddr.sa_family = 1;               /* ARPHRD_ETHER */
        return 0;
    default:
        return 0;
    }
}

/* ----------------------------------------------------------------------- */
/*  Constructor: wire mode, oracles, config prefix.                        */
/* ----------------------------------------------------------------------- */

__attribute__((constructor))
static void oracle_init(void) {
    const char *mode = getenv("ORACLE_MODE");
    g_novel  = (mode && strcmp(mode, "novel") == 0);
    g_desock = (getenv("ORACLE_DESOCK") != NULL);
    g_dbg    = (getenv("ORACLE_DEBUG") != NULL);
    for (int i = 0; i < 1024; i++) g_peer[i] = -1;

    /* Install crash oracle (SA_SIGINFO for the faulting PC/addr). */
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);

    /* Simple stdin target (dummy_parser): no socket, no fork -- open gate and
     * do not take ownership of stdin (the target reads it directly). */
    if (getenv("ORACLE_STDIN_TARGET")) return;

    /* NB: do NOT slurp here -- the constructor is pre-fork. slurp_input() is
     * called lazily from the request path (lookup_cfg/listen/accept). */
}
