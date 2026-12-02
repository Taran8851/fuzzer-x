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

/* Real command-injection separators only. Excludes bare '&', '<', '>', '\n'
 * (normal in HTTP query strings / CRLF) which otherwise false-fire whenever
 * a benign value reaches a shell sink. */
static int tainted_shell(const char *s) {
    if (!s || g_input_len == 0) return 0;
    static const char *seps[] = { "$(", "&&", "||", "${", ";", "|", "`", NULL };
    for (int i = 0; seps[i]; i++) {
        const char *tok = seps[i];
        size_t tl = strlen(tok);
        const char *at = strstr(s, tok);
        if (!at) continue;
        /* Separator + one context byte must be traceable to attacker input */
        char win[4] = {0};
        size_t k = 0;
        for (const char *q = at; *q && k < tl + 1 && k < 3; q++, k++) win[k] = *q;
        if (k >= tl && my_memmem(g_input, g_input_len, win, k))
            return 1;
        if (at > s && tl == 1) {
            char prev[3] = { at[-1], at[0], 0 };
            if (my_memmem(g_input, g_input_len, prev, 2))
                return 1;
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

/* Lightweight Path Traversal oracle (CWE-22): flags input-derived "../"
 * sequences before forwarding to the real kernel open syscall. */
int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (path && g_input_len > 0 && strstr(path, "../")) {
        const char *trav = strstr(path, "../");
        size_t cmp_len = strlen(trav);
        if (cmp_len > 6) cmp_len = 6;
        if (my_memmem(g_input, g_input_len, trav, cmp_len))
            fire("PATH_TRAVERSAL", __builtin_return_address(0), path);
    }
    return sys_open_raw(path, flags, mode);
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
static int   g_stdin_peeled = 0;

/* Peel fixed 16-byte config prefix in NOVEL mode; remainder is the payload. */
static void slurp_input(void) {
    if (g_slurped || !g_desock) return;
    g_slurped = 1;
    static unsigned char raw[INCAP];
    size_t total = 0;
    ssize_t r;
    while (total < sizeof(raw) &&
           (r = sys_read(0, raw + total, sizeof(raw) - total)) > 0) {
        total += (size_t)r;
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
