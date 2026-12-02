/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Puts a client program in the situation of transport 10.3 rule 4: it does not
 * run past the end of a phase while datagrams wait, the one it needs behind a
 * duplicate. A test translation unit includes this and then the program's .c
 * file, so the program under test is the shipped source.
 *
 * DRAIN_SHIM selects the case (unset: none):
 *   admit   in AWAIT_ADMIT: once the ADMIT waits in the socket, the next poll()
 *           takes past the end of the phase; a second RETRY is read before it
 *   push    in AWAIT_PUSH_ACK: the same with the first envelope and a second ADMIT
 *   error   admit, with a pending ICMP error reported between the two
 *   late    admit, but the time passes after a poll() that timed out
 *   flood   the socket is never empty: every recv() returns a one-octet datagram
 *
 * At exit it prints to stderr: shim stalls=<n>
 */
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

#include "shieldnet/sn_client.h"
#include "shieldnet/sn_demux.h"

static unsigned char shim_dup[2048]; /* a datagram to be read a second time */
static size_t shim_dup_len;
static int shim_error;               /* ... and an error after it */
static unsigned shim_stalls;

static int shim_is(const char *mode) {
    const char *m = getenv("DRAIN_SHIM");
    return m != NULL && strcmp(m, mode) == 0;
}

static void shim_report(void) { fprintf(stderr, "shim stalls=%u\n", shim_stalls); }

/* The last datagram of the class that opens the phase under test, if read. */
static unsigned char shim_seen[2048];
static size_t shim_seen_len;

static int shim_poll(struct pollfd *p, nfds_t n, int timeout) {
    if (shim_is("flood")) {
        p[0].revents = POLLIN;
        return 1;
    }
    if (shim_seen_len == 0 || shim_stalls != 0) return poll(p, n, timeout);
    /* The program has sent what answers shim_seen: wait for the reply, then do
     * not run until the phase is over. */
    struct pollfd one = { .fd = p[0].fd, .events = POLLIN };
    if (poll(&one, 1, 5000) != 1) {
        fprintf(stderr, "shim: no reply\n");
        exit(3);
    }
    unsigned ms = (shim_is("push") ? SN_PUSH_ACK_TIMEOUT_MS : SN_FINISH_PHASE_MS) + 100;
    struct timespec t = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000 };
    nanosleep(&t, NULL);
    shim_stalls++;
    atexit(shim_report);
    memcpy(shim_dup, shim_seen, shim_seen_len);
    shim_dup_len = shim_seen_len;
    shim_error = shim_is("error");
    if (shim_is("late")) {
        for (nfds_t i = 0; i < n; i++) p[i].revents = 0;
        return 0;
    }
    return poll(p, n, timeout);
}

static ssize_t shim_recv(int fd, void *buf, size_t len, int flags) {
    if (shim_is("flood")) {
        memset(buf, 0, 1);
        return 1;
    }
    if (shim_seen_len != 0 && shim_stalls == 0) {
        errno = EAGAIN; /* the reply has not arrived yet: the next poll() sees to it */
        return -1;
    }
    if (shim_dup_len != 0) {
        size_t n = shim_dup_len;
        shim_dup_len = 0;
        memcpy(buf, shim_dup, n);
        return (ssize_t)n;
    }
    if (shim_error) {
        shim_error = 0;
        errno = ECONNREFUSED;
        return -1;
    }
    ssize_t n = recv(fd, buf, len, flags);
    sn_class want = shim_is("push") ? SN_CLASS_ADMIT : SN_CLASS_RETRY;
    if (n > 0 && getenv("DRAIN_SHIM") != NULL && shim_seen_len == 0 &&
        sn_classify_datagram(SN_ROLE_CLIENT, buf, (size_t)n) == want) {
        memcpy(shim_seen, buf, (size_t)n);
        shim_seen_len = (size_t)n;
    }
    return n;
}

#define poll(p, n, t)       shim_poll(p, n, t)
#define recv(fd, b, l, f)   shim_recv(fd, b, l, f)
