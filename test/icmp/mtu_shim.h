/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * Prints to stderr, once, what the program's socket has for path MTU discovery:
 * shim mtu_probe=1 if IP_MTU_DISCOVER is IP_PMTUDISC_PROBE, =0 if not. Linux
 * only. icmp_shim.h calls it from a client's first poll(); a device's test
 * translation unit defines SHIM_RECVFROM and then includes this and the
 * program's .c file.
 */
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>

static void shim_report_mtu(int fd) {
#ifdef __linux__
    static int done;
    int v = -1;
    socklen_t l = sizeof v;
    if (done) return;
    done = 1;
    if (getsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v, &l) != 0) perror("shim: getsockopt");
    fprintf(stderr, "shim mtu_probe=%d\n", v == IP_PMTUDISC_PROBE);
#else
    (void)fd;
#endif
}

#ifdef SHIM_RECVFROM
static ssize_t shim_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *from,
                             socklen_t *fromlen) {
    shim_report_mtu(fd);
    return recvfrom(fd, buf, len, flags, from, fromlen);
}
#define recvfrom(fd, b, l, f, a, al) shim_recvfrom(fd, b, l, f, a, al)
#endif
