/*
 * dummy_parser.c  --  Layer-A safety-net target (Milestone §7).
 *
 * A tiny ARM-uClibc binary with 4 deliberately seeded bugs, one per defect
 * class the pipeline must detect. It mirrors httpd's shape just enough to
 * exercise the harness end-to-end WITHOUT depending on the hard httpd
 * bring-up: it reads one "request" from stdin and parses `key=value` fields.
 *
 * This file is intentionally NOT defensive -- the bugs are the point.
 *
 * Seeded defects:
 *   1. SIGSEGV        -- NULL deref when field "crash" is present.
 *   2. STACK OOB      -- strcpy of an over-long "name" value into a 64B buffer.
 *   3. CMD_INJECTION  -- system() built from the "host" value (reaches the
 *                        liboracle system() oracle; shell metachars flagged).
 *   4. DOS / hang     -- while(1) spin when the first byte of "mode" is 'Z'.
 *
 * Build (ARMv7 uClibc, dynamically linked against the rootfs loader):
 *   arm-linux-gnueabi-gcc -marm -march=armv7-a -o dummy_parser dummy_parser.c
 * (run under qemu-arm -L $ROOTFS; see run_fuzzer.sh)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAXREQ 4096

/* Return a pointer to the value of `key` in the parsed request, or NULL. */
static char *get_field(char *req, const char *key) {
    char needle[64];
    int n = snprintf(needle, sizeof(needle), "%s=", key);
    if (n < 0 || n >= (int)sizeof(needle)) return NULL;
    char *p = strstr(req, needle);
    if (!p) return NULL;
    p += strlen(needle);
    /* value runs to the next '&' or end */
    char *end = strpbrk(p, "&\r\n");
    if (end) *end = '\0';
    return p;
}

int main(void) {
    static char req[MAXREQ + 1];
    ssize_t got = read(0, req, MAXREQ);
    if (got <= 0) return 0;
    req[got] = '\0';

    /* The parser only engages once it sees a request line it recognises --
     * this gives the mutator a shallow "first parser" to get past, like a
     * real service, so coverage past this point is meaningful. */
    if (strncmp(req, "GET /goform/", 12) != 0 &&
        strncmp(req, "POST /goform/", 13) != 0)
        return 0;

    /* --- Bug 4: DoS / infinite loop ------------------------------------ */
    char *mode = get_field(req, "mode");
    if (mode && mode[0] == 'Z') {
        volatile int spin = 1;
        while (spin) { /* hang forever on trigger byte */ }
    }

    /* --- Bug 1: NULL deref SIGSEGV ------------------------------------- */
    char *crash = get_field(req, "crash");
    if (crash) {
        char *p = NULL;
        *p = 'x';            /* SIGSEGV */
    }

    /* --- Bug 2: stack OOB via strcpy ----------------------------------- */
    char *name = get_field(req, "name");
    if (name) {
        char small[64];
        strcpy(small, name); /* no bounds check -> stack smash on long name */
        /* touch it so the copy isn't optimised away */
        if (small[0] == '!') write(1, small, 1);
    }

    /* --- Bug 3: command injection -------------------------------------- */
    char *host = get_field(req, "host");
    if (host) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
        system(cmd);         /* host="x; reboot" etc -> CMD_INJECTION oracle */
    }

    write(1, "OK\n", 3);
    return 0;
}
