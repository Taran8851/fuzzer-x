/*
 * liboracle.c  --  LD_PRELOAD bring-up shim, config co-fuzzing seam, and
 *                  beyond-crash defect oracles for ARMv7 uClibc firmware.
 *
 * Three responsibilities:
 *
 *  (A) BRING-UP SHIMS  -- satisfy the environment stripped firmware services
 *      expect under user-mode QEMU without physical hardware or backing NVRAM:
 *        - config channel : bcm_nvram_*, nvram_*, GetValue, envram_* return
 *          values from a defaults table (never NULL).
 *        - hardware/net   : get_link_status, ioctl(SIOCGIF*) return canned LAN
 *          state so httpd leaves its interface-wait loop.
 *        - process model  : fork() -> 0, daemon() -> 0 to keep request handling
 *          in-process under the coverage forkserver.
 *        - self-desock    : socket/bind/listen/connect/accept/close hooks
 *          deliver one HTTP request per exec from stdin via socketpair.
 *
 *  (B) DEFECT ORACLES (beyond bare SIGSEGV):
 *        - CMD_INJECTION (CWE-78)  : system / popen / execve / doSystemCmd;
 *          swallows execution (defensive, C7) and flags when shell delimiter
 *          tokens appear in both the sink argument and the current input.
 *        - PATH_TRAVERSAL (CWE-22) : open(); flags "../" sequences derived
 *          from the current input before forwarding via raw kernel syscall.
 *        - MEMORY SIGNALS          : SIGSEGV / SIGABRT / SIGBUS handler logs
 *          the faulting PC (arm_pc) and address before re-raising.
 *
 *  (C) CONFIG-CHANNEL CO-FUZZING SEAM (Novel Contribution, C1):
 *      In NOVEL mode (ORACLE_MODE=novel), a FIXED 16-byte config-control prefix
 *      at the front of every test case:
 *          [ 16-byte config control prefix | network / stdin payload ]
 *      steers both known and unknown NVRAM/Cfm getters. Because the prefix has
 *      fixed width (no length header to corrupt under mutation), every test
 *      case deterministically exercises both config and payload channels under
 *      joint edge-coverage feedback.
 *
 *      When ORACLE_LOG_CFG=1 (triage replay only; zero fuzzing overhead),
 *      each config lookup emits `[CFG] <key>=<value>` to stderr so triage
 *      records exact config_state.json artifacts.
 *
 * Zero dlsym()/RTLD_NEXT dependencies: links only against uClibc libc.so.0.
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
#include <sys/mman.h>
#include <sys/shm.h>

#define CFG_PREFIX_LEN 16

/* Raw kernel syscalls avoid dlsym(RTLD_NEXT) / libdl.so.0 on uClibc rootfs. */
static ssize_t sys_read(int fd, void *buf, size_t n) {
    return (ssize_t)syscall(SYS_read, fd, buf, n);
}

static int sys_open_raw(const char *path, int flags, mode_t mode) {
#ifdef SYS_open
    return (int)syscall(SYS_open, path, flags, mode);
#else
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
#endif
}

/* Own memmem: older uClibc builds may not export the GNU extension. */
static void *my_memmem(const void *h, size_t hn, const void *n, size_t nn) {
    if (nn == 0) return (void *)h;
    if (hn < nn) return NULL;
    const unsigned char *hp = (const unsigned char *)h;
    const unsigned char first = *(const unsigned char *)n;
    for (size_t i = 0; i + nn <= hn; i++) {
        if (hp[i] == first && memcmp(hp + i, n, nn) == 0)
            return (void *)(hp + i);
    }
    return NULL;
}

/* ----------------------------------------------------------------------- */
/*  Mode + current-input capture                                           */
/* ----------------------------------------------------------------------- */

static int   g_novel   = 0;        /* 1 = NOVEL (config co-fuzzing live)   */
static int   g_desock  = 0;        /* 1 = socket desock mode (httpd)       */
static int   g_stdin_t = 0;        /* 1 = stdin target mode (dummy_parser) */
static int   g_dbg     = 0;        /* ORACLE_DEBUG: trace fd choreography  */
static int   g_log_cfg = 0;        /* ORACLE_LOG_CFG: log config reads     */
static volatile sig_atomic_t g_fired = 0;

#define DBG(...) do { \
    if (g_dbg) { \
        char _b[192]; \
        int _n = snprintf(_b, sizeof _b, __VA_ARGS__); \
        if (_n > 0) { ssize_t _w = write(2, _b, (size_t)_n); (void)_w; } \
    } \
} while (0)

/* Attacker-controlled request bytes captured per exec for oracle matching. */
#define INCAP 8192
static char   g_input[INCAP];
static size_t g_input_len = 0;

static void capture_input(const void *buf, size_t n) {
    if (!buf || n == 0 || g_input_len >= INCAP) return;
    size_t room = INCAP - g_input_len;
    size_t take = n < room ? n : room;
    memcpy(g_input + g_input_len, buf, take);
    g_input_len += take;
}

/* ----------------------------------------------------------------------- */
/*  (A) CONFIG DEFAULTS TABLE  +  (C) CO-FUZZING STEERING                  */
/* ----------------------------------------------------------------------- */

struct cfg_key {
    const char *key;
    const char *vals[4];   /* [0] = sane default; [1..3] = novel candidates */
    int         nvals;
};

static struct cfg_key g_cfg[] = {
    { "lan.ip",        { "192.168.0.1", "0.0.0.0", "255.255.255.255", "" }, 4 },
    { "wan0.ip",       { "0.0.0.0",     "10.0.0.2", "",  "1" },             4 },
    { "sys.workmode",  { "1",           "0", "2", "3" },                    4 },
    { "wl0.ssid",      { "Tenda_X",     "", "A", "Tenda_Guest" },           4 },
    { "login.enable",  { "1",           "0", "1", "0" },                    4 },
    { "firewall.en",   { "1",           "0", "1", "0" },                    4 },
    { "upnp.enable",   { "0",           "1", "0", "1" },                    4 },
    { "telnet.enable", { "0",           "1", "0", "1" },                    4 },
    { "http_lanport",  { "80",          "8080", "0", "" },                  4 },
    { "remote_enable", { "0",           "1", "0", "1" },                    4 },
    { "adv.iptv.st",   { "0",           "1", "2", "" },                     4 },
    { "sys.sched.wifi",{ "0",           "1", "0", "1" },                    4 },
};
static const int g_cfg_n = (int)(sizeof(g_cfg) / sizeof(g_cfg[0]));

/* Generic candidate pool for unknown firmware keys discovered dynamically
 * at runtime. Index 0 ("") matches the safe baseline default. */
static const char *g_generic_vals[4] = { "", "1", "0", "192.168.0.1" };

/* Fixed 16-byte config-control prefix carved from the front of NOVEL inputs. */
static unsigned char g_prefix[CFG_PREFIX_LEN];
static size_t        g_prefix_len = 0;
static size_t        g_key_seen   = 0;

static void log_cfg_read(const char *name, const char *val, int non_default) {
    if (!g_log_cfg || !name) return;
    char line[256];
    int n = snprintf(line, sizeof(line), "[CFG] %s=%s (override=%d)\n",
                     name, val ? val : "", non_default);
    if (n > 0) {
        ssize_t w = write(2, line, (size_t)n);
        (void)w;
    }
}

static const char *lookup_cfg(const char *name) {
    if (!name) return "";
    /* Known table first */
    for (int i = 0; i < g_cfg_n; i++) {
        if (strcmp(name, g_cfg[i].key) == 0) {
            int idx = 0;
            if (g_novel && g_prefix_len > 0) {
                unsigned char b = g_prefix[g_key_seen % g_prefix_len];
                idx = (int)(b % (unsigned char)g_cfg[i].nvals);
            }
            g_key_seen++;
            const char *res = g_cfg[i].vals[idx];
            log_cfg_read(name, res, idx != 0);
            return res;
        }
    }
    /* Unknown key: baseline returns "" (never NULL); novel steers across
     * the generic candidate pool so newly encountered firmware keys are
     * also explored under coverage feedback. */
    int idx = 0;
    if (g_novel && g_prefix_len > 0) {
        unsigned char b = g_prefix[g_key_seen % g_prefix_len];
        idx = (int)(b & 3u);
    }
    g_key_seen++;
    const char *res = g_generic_vals[idx];
    log_cfg_read(name, res, idx != 0);
    return res;
}

/* ----------------------------------------------------------------------- */
/*  (A) CONFIG CHANNEL SHIMS (exported; override libnvram/libCfm)          */
/* ----------------------------------------------------------------------- */

char *bcm_nvram_get(const char *name)            { return (char *)lookup_cfg(name); }
char *nvram_get(const char *name)                { return (char *)lookup_cfg(name); }
char *envram_get_value(const char *name)         { return (char *)lookup_cfg(name); }

int bcm_nvram_match(const char *name, const char *val) {
    const char *v = lookup_cfg(name);
    return (v && val && strcmp(v, val) == 0) ? 1 : 0;
}

int GetValue(const char *name, char *out) {
    const char *v = lookup_cfg(name);
    if (!out) return 0;
    if (!v) { out[0] = '\0'; return 0; }
    strcpy(out, v);
    return (int)strlen(v);
}

int bcm_nvram_set(const char *n, const char *v)   { (void)n; (void)v; return 0; }
int envram_set_value(const char *n, const char *v){ (void)n; (void)v; return 0; }
int bcm_nvram_commit(void)                        { return 0; }
int nvram_commit(void)                            { return 0; }
int envram_commit(void)                           { return 0; }
int envram_to_nvram(void)                         { return 0; }
int envram_check_list(const char *n)              { (void)n; return 0; }
int nvram_check_list(const char *n)               { (void)n; return 0; }

/* ----------------------------------------------------------------------- */
/*  (A) HARDWARE & DAEMONISATION SHIMS                                     */
/* ----------------------------------------------------------------------- */

int get_link_status(void) { return 1; }

pid_t fork(void) { return 0; }
int   daemon(int nochdir, int noclose) { (void)nochdir; (void)noclose; return 0; }

/* Old uClibc LinuxThreads libpthread.so.0 calls clone(CLONE_SIGHAND) without
 * CLONE_THREAD, which modern Linux/qemu-user rejects with EINVAL and crashes
 * inside libpthread (false positive, e.g. /goform/ate -> InitMfgTask).
 * Stubbing pthread_create/detach/join eliminates this emulation artifact. */
int pthread_create(unsigned long *thread, const void *attr,
                   void *(*start_routine)(void *), void *arg) {
    (void)attr; (void)start_routine; (void)arg;
    if (thread) *thread = 1;
    return 0;
}
int pthread_detach(unsigned long thread) { (void)thread; return 0; }
int pthread_join(unsigned long thread, void **retval) {
    (void)thread;
    if (retval) *retval = NULL;
    return 0;
}

/* Prevent target daemons (e.g. Tenda httpd init_core_dump) from enabling
 * RLIMIT_CORE and filling the host disk with gigabytes of qemu_*.core files. */
int setrlimit(int resource, const void *rlim) {
    (void)rlim;
    if (resource == 4 /* RLIMIT_CORE */) return 0;
    return 0;
}

/* Protect the fuzzer forkserver process group from target kill(-1/0, ...). */
int kill(pid_t pid, int sig) {
    if (pid <= 0) return 0;
    return (int)syscall(SYS_kill, pid, sig);
}

/* Eliminate daemon init sleep(1)/nanosleep() stalls under emulation:
 * profiling Tenda AC15 httpd showed 1.00s wall-clock sleep vs 23ms CPU time. */
unsigned int sleep(unsigned int seconds) { (void)seconds; return 0; }
int usleep(useconds_t usec) { (void)usec; return 0; }
int nanosleep(const struct timespec *req, struct timespec *rem) {
    (void)req;
    if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
    return 0;
}

/* ----------------------------------------------------------------------- */
/*  (B) ORACLES: COMMAND INJECTION (CWE-78) & PATH TRAVERSAL (CWE-22)      */
/* ----------------------------------------------------------------------- */

static int tainted_shell(const char *s) {
    if (!s || g_input_len == 0) return 0;

    /* Multi-char shell operators: the sequence must appear in the sink arg
     * AND in the captured input (taint tie). Bare '&' (the HTTP query-param
     * separator), '>' and '<' are ordinary request bytes and are NOT
     * injection triggers; only the real operators "$(", "&&", "||" are. */
    static const char *seq[] = { "$(", "&&", "||" };
    for (int i = 0; i < 3; i++) {
        if (strstr(s, seq[i]) && my_memmem(g_input, g_input_len, seq[i], 2))
            return 1;
    }

    /* Single-char separators / substitution: ';' '|' backtick newline. */
    const char *meta = ";|`\n";
    if (!s[strcspn(s, meta)]) return 0;
    for (const char *p = s; *p; p++) {
        if (strchr(meta, *p)) {
            char win[5] = {0};
            int k = 0;
            for (const char *q = p; *q && k < 4; q++, k++) win[k] = *q;
            if (k >= 2 && my_memmem(g_input, g_input_len, win, (size_t)k))
                return 1;
            /* Also match a 2-byte window ending at *p (e.g. "x;" at end) */
            if (p > s) {
                char prev[3] = { p[-1], p[0], 0 };
                if (my_memmem(g_input, g_input_len, prev, 2))
                    return 1;
            }
        }
    }
    return 0;
}

static void fire(const char *tag, void *caller_ra, const char *detail) {
    g_fired = 1;
    /* Emit BOTH pc= and ra= using the caller return address so triage
     * deduplicates distinct vulnerable call sites accurately. */
    fprintf(stderr, "[ORACLE:%s] pc=%p ra=%p detail=%s\n",
            tag, caller_ra, caller_ra, detail ? detail : "");
    fflush(stderr);
    abort();
}

int system(const char *cmd) {
    if (tainted_shell(cmd))
        fire("CMD_INJECTION", __builtin_return_address(0), cmd);
    return 0;
}

/* Tenda printf-style wrapper around system(): format and inspect before
 * swallowing execution (C7 defensive containment). */
int doSystemCmd(const char *fmt, ...) {
    if (fmt) {
        char buf[1024];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        if (tainted_shell(buf))
            fire("CMD_INJECTION", __builtin_return_address(0), buf);
    }
    return 0;
}

FILE *popen(const char *cmd, const char *mode) {
    (void)mode;
    if (tainted_shell(cmd))
        fire("CMD_INJECTION", __builtin_return_address(0), cmd);
    return NULL;
}

int execve(const char *path, char *const argv[], char *const envp[]) {
    (void)envp;
    if (path && (strstr(path, "/sh") || strstr(path, "bash")) && argv) {
        for (int i = 1; argv[i] != NULL; i++) {
            if (tainted_shell(argv[i]))
                fire("CMD_INJECTION", __builtin_return_address(0), argv[i]);
        }
    }
    return 0;
}

static int open_impl(const char *path, int flags, mode_t mode, void *ra) {
    if (path && g_input_len > 0 && strstr(path, "../")) {
        const char *trav = strstr(path, "../");
        size_t cmp_len = strlen(trav);
        if (cmp_len > 6) cmp_len = 6;
        if (my_memmem(g_input, g_input_len, trav, cmp_len))
            fire("PATH_TRAVERSAL", ra, path);
    }
    return sys_open_raw(path, flags, mode);
}

/* Export both `open` and `open64` explicitly via asm names so toolchains with
 * _FILE_OFFSET_BITS=64 (which redirect `open` -> `open64` in <fcntl.h>) never
 * emit duplicate `open64` symbols or drop the `open` interposer. */
int fzx_open(const char *path, int flags, ...) __asm__("open");
int fzx_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return open_impl(path, flags, mode, __builtin_return_address(0));
}

int fzx_open64(const char *path, int flags, ...) __asm__("open64");
int fzx_open64(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return open_impl(path, flags, mode, __builtin_return_address(0));
}

/* httpd uses fopen heavily; mirror the open() traversal oracle. No dlsym to
 * the real fopen (house style), so forward through the existing raw-open path
 * and wrap the fd with fdopen(). */
FILE *fopen(const char *path, const char *mode) {
    if (path && g_input_len > 0 && strstr(path, "../")) {
        const char *trav = strstr(path, "../");
        size_t cmp_len = strlen(trav);
        if (cmp_len > 6) cmp_len = 6;
        if (my_memmem(g_input, g_input_len, trav, cmp_len))
            fire("PATH_TRAVERSAL", __builtin_return_address(0), path);
    }
    int flags = O_RDONLY;
    if (mode) {
        int plus = (strchr(mode, '+') != NULL);
        if (mode[0] == 'r') flags = plus ? O_RDWR : O_RDONLY;
        else if (mode[0] == 'w') flags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
        else if (mode[0] == 'a') flags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
    }
    int fd = sys_open_raw(path, flags, 0666);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, mode);
    if (!fp) { syscall(SYS_close, fd); return NULL; }
    return fp;
}

/* ----------------------------------------------------------------------- */
/*  (B) ORACLE: MEMORY SIGNALS                                             */
/* ----------------------------------------------------------------------- */

static void crash_handler(int sig, siginfo_t *si, void *ucv) {
    if (!g_fired) {
        g_fired = 1;
        const char *tag = (sig == SIGSEGV) ? "SIGSEGV"
                        : (sig == SIGABRT) ? "SIGABRT"
                        : (sig == SIGBUS)  ? "SIGBUS"  : "SIGNAL";
        unsigned long pc = 0;
        if (ucv) {
            ucontext_t *uc = (ucontext_t *)ucv;
#if defined(__arm__)
            pc = (unsigned long)uc->uc_mcontext.arm_pc;
#elif defined(__x86_64__)
            pc = (unsigned long)uc->uc_mcontext.gregs[REG_RIP];
#endif
        }
        void *addr = si ? si->si_addr : 0;
        char line[112];
        int n = snprintf(line, sizeof(line),
                         "[ORACLE:%s] pc=0x%lx addr=%p\n", tag, pc, addr);
        if (n > 0) { ssize_t w = write(2, line, (size_t)n); (void)w; }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* ----------------------------------------------------------------------- */
/*  Input ownership + minimal self-desock                                  */
/* ----------------------------------------------------------------------- */

static int   g_accepted = 0;
static int   g_conn_fd  = -1;
static unsigned char g_is_client[1024];
static int   g_peer[1024];
static unsigned char g_pl[INCAP];
static size_t g_pl_len  = 0;
static int   g_slurped  = 0;
static int   g_persist  = 0;        /* 1 = qemu persistent loop                */
static unsigned char *g_shm = NULL; /* __AFL_SHM_FUZZ testcase buffer          */
static int   g_stdin_peeled = 0;

/* ----------------------------------------------------------------------- */
/*  (B) ORACLE: MEM_EXHAUSTION (CWE-789) + self-contained allocator        */
/* ----------------------------------------------------------------------- */
/* Interposing malloc shadows uClibc's everywhere (intra-libc calls go via
 * the PLT, so there is no dlsym-free way to forward to the real allocator).
 * We therefore back every allocation from a lazily-mmap'd bump arena; free()
 * is a no-op (one request per exec, the process _exit()s after serving it,
 * so leaking is harmless). The hooks fire MEM_EXHAUSTION when a single
 * request exceeds 256 MiB, gated on g_slurped so init-time allocations
 * (before the request is read) never trip it.
 *
 * OPT-IN ONLY: replacing the target's allocator with a metadata-free bump
 * arena can MASK heap-corruption bugs (nothing for an overflow to corrupt) and
 * is not guaranteed safe on a target that allocates >64 MiB per request. So
 * this whole block is compiled out by default — a default build does NOT
 * interpose malloc, and httpd runs on the real uClibc allocator (faithful; its
 * heap bugs still surface as SIGSEGV/SIGABRT). Build with -DORACLE_MEM_ORACLE
 * to enable the arena + the MEM_EXHAUSTION / CWE-789 oracle for DoS hunting. */
#ifdef ORACLE_MEM_ORACLE
#define MEM_THRESHOLD ((size_t)256 * 1024 * 1024)
#define ARENA_SZ      ((size_t)64  * 1024 * 1024)
static unsigned char *g_arena = NULL;
static size_t g_arena_off = 0, g_arena_cap = 0;

static void *arena_alloc(size_t n) {
    n = (n + 7u) & ~(size_t)7u;                 /* 8-byte align */
    if (!g_arena || g_arena_off + n + 8 > g_arena_cap) {
        size_t cap = ARENA_SZ;
        if (n + 8 > cap) cap = n + 8;
        void *m = (void *)syscall(SYS_mmap2, 0, cap, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) return NULL;
        g_arena = m; g_arena_cap = cap; g_arena_off = 0;
    }
    unsigned char *p = g_arena + g_arena_off;
    *(size_t *)p = n;                           /* header: usable size */
    g_arena_off += n + 8;
    return p + 8;
}

static void mem_check(size_t n, void *ra) {
    if (g_slurped && n >= MEM_THRESHOLD)
        fire("MEM_EXHAUSTION", ra, "oversized allocation request");
}

void *malloc(size_t n) {
    mem_check(n, __builtin_return_address(0));
    return arena_alloc(n);
}
void *calloc(size_t a, size_t b) {
    size_t n = a * b;
    mem_check(n, __builtin_return_address(0));
    return arena_alloc(n);                       /* mmap pages are zero-filled */
}
void *realloc(void *p, size_t n) {
    mem_check(n, __builtin_return_address(0));
    void *q = arena_alloc(n);
    if (p && q) {
        size_t old = *((size_t *)p - 1);
        memcpy(q, p, old < n ? old : n);
    }
    return q;
}
void free(void *p) { (void)p; }
#endif /* ORACLE_MEM_ORACLE */

/* Peel fixed 16-byte config prefix in NOVEL mode; remainder is the payload.
 * Persistent mode: re-read a FRESH testcase from the AFL shared-memory fuzz
 * buffer (__AFL_SHM_FUZZ: u32 length header + data) on every loop iteration,
 * so each reused connection carries a different input. Non-persistent mode is
 * unchanged (slurp stdin exactly once). */
static void slurp_input(void) {
    if (!g_desock) return;
    if (g_slurped && !g_persist) return;
    g_slurped = 1;
    /* Reset per-request state on every persistent loop iteration so taint
     * capture (g_input_len) never saturates and config steering (g_key_seen)
     * stays deterministic and matches fresh single-input triage replay. */
    g_input_len  = 0;
    g_key_seen   = 0;
    g_prefix_len = 0;
    g_pl_len     = 0;
    g_fired      = 0;
    static unsigned char raw[INCAP];
    size_t total = 0;
    if (g_persist && g_shm) {
        unsigned int n = *(volatile unsigned int *)g_shm;   /* length header */
        if (n > INCAP) n = INCAP;
        memcpy(raw, g_shm + sizeof(unsigned int), n);
        total = n;
    } else {
        ssize_t r;
        while (total < sizeof(raw) &&
               (r = sys_read(0, raw + total, sizeof(raw) - total)) > 0) {
            total += (size_t)r;
        }
    }

    unsigned char *payload = raw;
    size_t plen = total;
    if (g_novel && total >= CFG_PREFIX_LEN) {
        memcpy(g_prefix, raw, CFG_PREFIX_LEN);
        g_prefix_len = CFG_PREFIX_LEN;
        payload = raw + CFG_PREFIX_LEN;
        plen    = total - CFG_PREFIX_LEN;
    }
    capture_input(payload, plen);

    if (plen > sizeof(g_pl)) plen = sizeof(g_pl);
    memcpy(g_pl, payload, plen);
    g_pl_len = plen;
    DBG("[oracle] slurp: payload=%zu bytes (novel prefix=%zu)\n",
        g_pl_len, g_prefix_len);
}

ssize_t read(int fd, void *buf, size_t n) {
    if (g_desock && fd >= 0 && fd < 1024 && g_is_client[fd])
        return 0; /* IPC reply -> EOF */

    /* In stdin-target mode + NOVEL, peel the fixed 16-byte config prefix
     * once on the first read from fd 0 so Layer-A targets exercise C1 too. */
    if (g_stdin_t && g_novel && fd == 0 && !g_stdin_peeled) {
        g_stdin_peeled = 1;
        size_t got = 0;
        while (got < CFG_PREFIX_LEN) {
            ssize_t r = sys_read(0, g_prefix + got, CFG_PREFIX_LEN - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        g_prefix_len = got;
    }

    ssize_t r = sys_read(fd, buf, n);
    /* Only capture attacker input bytes; in desock mode slurp_input()
     * already captured the exact payload (avoid polluting taint with
     * /proc/uptime or webroot file reads). */
    if (r > 0 && !g_desock && fd == 0)
        capture_input(buf, (size_t)r);
    return r;
}

ssize_t recv(int fd, void *buf, size_t n, int flags) {
    (void)flags;
    return read(fd, buf, n);
}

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

int bind(int s, const struct sockaddr *a, socklen_t l) {
    (void)s; (void)a; (void)l;
    return 0;
}

int listen(int s, int b) {
    (void)b;
    if (s >= 0 && s < 1024 && g_peer[s] >= 0) {
        char t = '!';
        ssize_t w = write(g_peer[s], &t, 1);
        (void)w;
        /* Clear bit 0 on ARM Thumb-2 return addresses for AFL_ENTRYPOINT. */
        uintptr_t ra = ((uintptr_t)__builtin_return_address(0)) & ~(uintptr_t)1;
        DBG("[oracle] listen(%d) ret=0x%lx (candidate AFL_ENTRYPOINT)\n",
            s, (unsigned long)ra);
    }
    return 0;
}

int setsockopt(int s, int lv, int o, const void *v, socklen_t l) {
    (void)s; (void)lv; (void)o; (void)v; (void)l;
    return 0;
}

int connect(int s, const struct sockaddr *a, socklen_t l) {
    (void)a; (void)l;
    if (s >= 0 && s < 1024) g_is_client[s] = 1;
    DBG("[oracle] connect(%d) -> faked ok (client)\n", s);
    return 0;
}

int accept(int s, struct sockaddr *a, socklen_t *l) {
    (void)s; (void)a; (void)l;
    /* Persistent smoke test: qemu loops the serve function, so accept() must
     * succeed once per iteration (not EAGAIN after the first). The payload is
     * slurped once and reused each loop -- enough to measure whether looping
     * avoids the per-exec init cost; real per-iteration inputs come later. */
    if (g_accepted && !g_persist) { errno = EAGAIN; return -1; }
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
    close(cp[1]);
    g_conn_fd = cp[0];
    DBG("[oracle] accept(%d) -> conn fd %d (%zu payload bytes)\n",
        s, cp[0], g_pl_len);
    return cp[0];
}

int accept4(int s, struct sockaddr *a, socklen_t *l, int flags) {
    (void)flags;
    return accept(s, a, l);
}

int close(int fd) {
    int r = (int)syscall(SYS_close, fd);
    if (g_accepted && fd == g_conn_fd) {
        /* Persistent: let the serve function return so qemu loops it; do NOT
         * _exit (that would kill the whole process and defeat the loop). */
        if (g_persist) { g_conn_fd = -1; return r; }
        DBG("[oracle] close(conn fd %d) -> request served, exit\n", fd);
        _exit(0);
    }
    return r;
}

int ioctl(int fd, unsigned long req, ...) {
    (void)fd;
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    struct ifreq *ifr = (struct ifreq *)arg;
    switch (req) {
    case SIOCGIFADDR:
    case SIOCGIFDSTADDR:
    case SIOCGIFBRDADDR: {
        struct sockaddr_in *s = (struct sockaddr_in *)&ifr->ifr_addr;
        s->sin_family = AF_INET;
        s->sin_addr.s_addr = htonl(0xC0A80001); /* 192.168.0.1 */
        return 0;
    }
    case SIOCGIFNETMASK: {
        struct sockaddr_in *s = (struct sockaddr_in *)&ifr->ifr_addr;
        s->sin_family = AF_INET;
        s->sin_addr.s_addr = htonl(0xFFFFFF00); /* 255.255.255.0 */
        return 0;
    }
    case SIOCGIFFLAGS:
        ifr->ifr_flags = IFF_UP | IFF_BROADCAST | IFF_RUNNING;
        return 0;
    case SIOCGIFHWADDR:
        memset(&ifr->ifr_hwaddr, 0, sizeof(ifr->ifr_hwaddr));
        ifr->ifr_hwaddr.sa_family = 1; /* ARPHRD_ETHER */
        return 0;
    default:
        return 0;
    }
}

/* ----------------------------------------------------------------------- */
/*  Constructor                                                            */
/* ----------------------------------------------------------------------- */

__attribute__((constructor))
static void oracle_init(void) {
    const char *mode = getenv("ORACLE_MODE");
    g_novel   = (mode && strcmp(mode, "novel") == 0);
    g_desock  = (getenv("ORACLE_DESOCK") != NULL);
    g_persist = (getenv("ORACLE_PERSISTENT") != NULL);
    if (g_persist) {
        const char *id = getenv("__AFL_SHM_FUZZ_ID");
        if (id) {
            void *p = shmat(atoi(id), NULL, 0);     /* attach testcase buffer */
            if (p != (void *)-1) g_shm = (unsigned char *)p;
        }
    }
    g_stdin_t = (getenv("ORACLE_STDIN_TARGET") != NULL);
    g_dbg     = (getenv("ORACLE_DEBUG") != NULL);
    g_log_cfg = (getenv("ORACLE_LOG_CFG") != NULL);
    for (int i = 0; i < 1024; i++) g_peer[i] = -1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
}
