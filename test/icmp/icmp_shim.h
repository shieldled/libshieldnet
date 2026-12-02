/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Counts a client program's poll() and send calls, and makes its sends meet a
 * pending ICMP error. A test translation unit includes this and then the
 * program's .c file, so the program under test is the shipped source.
 *
 * ICMP_SHIM selects what a send meets (unset: nothing, calls are only counted):
 *   refused         a real pending ECONNREFUSED: the socket is pointed at a
 *                   closed port of the peer for one datagram, then back, so the
 *                   kernel itself fails the program's send and clears the error
 *   once:<errno>    the send fails with <errno>; a retry goes through
 *   always:<errno>  every call fails with <errno>
 * A retry is the same datagram again with no poll() in between.
 *
 * At exit it prints to stderr: shim polls=<n> calls=<n> failed=<n> ms=<n>
 * (calls: send calls, failed: those that failed, ms: since the first poll).
 * At the first poll it prints what mtu_shim.h does.
 */
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "mtu_shim.h"

static unsigned shim_polls, shim_calls, shim_failed;
static struct timespec shim_t0;
static uint8_t shim_last[2048];
static size_t shim_last_len; /* 0: the next send is a new datagram */

static void shim_report(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    long ms = (long)(t.tv_sec - shim_t0.tv_sec) * 1000 + (t.tv_nsec - shim_t0.tv_nsec) / 1000000;
    fprintf(stderr, "shim polls=%u calls=%u failed=%u ms=%ld\n", shim_polls, shim_calls,
            shim_failed, ms);
}

static void shim_die(const char *what) {
    fprintf(stderr, "shim: %s: %s\n", what, strerror(errno));
    exit(3);
}

static int shim_errno(const char *name) {
    static const struct { const char *name; int e; } tab[] = {
        { "ECONNREFUSED", ECONNREFUSED }, { "EHOSTUNREACH", EHOSTUNREACH },
        { "ENETUNREACH", ENETUNREACH },   { "EHOSTDOWN", EHOSTDOWN },
        { "ENOPROTOOPT", ENOPROTOOPT },   { "EPROTO", EPROTO },
        { "EMSGSIZE", EMSGSIZE },         { "EPERM", EPERM },
#ifdef ENONET
        { "ENONET", ENONET },
#endif
    };
    for (size_t i = 0; i < sizeof tab / sizeof tab[0]; i++)
        if (strcmp(name, tab[i].name) == 0) return tab[i].e;
    errno = EINVAL;
    shim_die(name);
    return 0;
}

/* Leave a port-unreachable pending on fd, which stays connected to its peer. */
static void shim_pend_refused(int fd) {
    struct sockaddr_in peer, closed;
    socklen_t l = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &l) != 0) shim_die("getpeername");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    closed = peer;
    closed.sin_port = 0;
    l = sizeof closed;
    if (s < 0 || bind(s, (struct sockaddr *)&closed, sizeof closed) != 0 ||
        getsockname(s, (struct sockaddr *)&closed, &l) != 0)
        shim_die("closed port");
    close(s);
    /* poll waits for the error without clearing it: the ICMP message finds the
     * socket only while it is still connected to the closed port. */
    struct pollfd p = { .fd = fd, .events = 0 };
    if (connect(fd, (struct sockaddr *)&closed, sizeof closed) != 0 || send(fd, "", 1, 0) != 1 ||
        poll(&p, 1, 1000) != 1 || connect(fd, (struct sockaddr *)&peer, sizeof peer) != 0)
        shim_die("pend");
}

static ssize_t shim_sendto(int fd, const void *buf, size_t len, int flags,
                           const struct sockaddr *to, socklen_t tolen) {
    const char *mode = getenv("ICMP_SHIM");
    int retry = shim_last_len != 0 && shim_last_len == len && memcmp(shim_last, buf, len) == 0;
    int fresh = mode != NULL && !retry, refused = fresh && strcmp(mode, "refused") == 0;
    int inject = 0;
    ssize_t n = -1;
    shim_calls++;
    if (mode != NULL && strncmp(mode, "always:", 7) == 0) inject = shim_errno(mode + 7);
    else if (fresh && strncmp(mode, "once:", 5) == 0) inject = shim_errno(mode + 5);
    else if (mode != NULL && strncmp(mode, "once:", 5) != 0 && strcmp(mode, "refused") != 0) {
        errno = EINVAL;
        shim_die(mode);
    }
    if (refused) shim_pend_refused(fd);
    if (inject != 0) errno = inject;
    else n = sendto(fd, buf, len, flags, to, tolen);
    if (refused && (n >= 0 || errno != ECONNREFUSED)) shim_die("the send met no pending error");
    shim_last_len = 0;
    if (n < 0) {
        shim_failed++;
        if (len <= sizeof shim_last) {
            memcpy(shim_last, buf, len);
            shim_last_len = len;
        }
    }
    return n;
}

static int shim_poll(struct pollfd *p, nfds_t n, int timeout) {
    if (shim_polls++ == 0) {
        clock_gettime(CLOCK_MONOTONIC, &shim_t0);
        atexit(shim_report);
        shim_report_mtu(p[0].fd);
    }
    shim_last_len = 0;
    return poll(p, n, timeout);
}

#define poll(p, n, t)               shim_poll(p, n, t)
#define send(fd, b, l, f)           shim_sendto(fd, b, l, f, NULL, 0)
#define sendto(fd, b, l, f, to, tl) shim_sendto(fd, b, l, f, to, tl)
