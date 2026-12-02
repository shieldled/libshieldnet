/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* examples/example_util.h's local-prefix table, from a host whose addresses the
 * test chooses: every IPv4 address is in it, however many there are. */
#define _GNU_SOURCE
#include <ifaddrs.h>
#include <stdlib.h>

static int fake_getifaddrs(struct ifaddrs **out);
static void fake_freeifaddrs(struct ifaddrs *list);
static int g_fail_calloc, g_live, g_lists;
static void *count_calloc(size_t n, size_t size) {
    void *p = g_fail_calloc ? NULL : calloc(n, size);
    if (p) g_live++;
    return p;
}
static void count_free(void *p) { if (p) g_live--; free(p); }

#define getifaddrs fake_getifaddrs
#define freeifaddrs fake_freeifaddrs
#define calloc count_calloc
#define free count_free
#include "../../examples/example_util.h"
#undef calloc
#undef free

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

/* 10.<i / 256>.<i % 256>.5/24 for i in [0, g_n), each preceded by the entries a
 * real host has too: an IPv6 address, and one without an address or a mask. */
#define MAX 600
static int g_n, g_rc;
static struct ifaddrs g_list[4 * MAX];
static struct sockaddr_in g_addr[MAX], g_mask;
static struct sockaddr_in6 g_six;

static int fake_getifaddrs(struct ifaddrs **out) {
    int k = 0;
    if (g_rc != 0) { errno = ENOMEM; return -1; }
    memset(g_list, 0, sizeof g_list);
    g_mask.sin_family = AF_INET; g_mask.sin_addr.s_addr = htonl(0xffffff00u);
    g_six.sin6_family = AF_INET6;
    for (int i = 0; i < g_n; i++) {
        g_addr[i].sin_family = AF_INET;
        g_addr[i].sin_addr.s_addr = htonl(0x0a000005u | (uint32_t)i << 8);
        g_list[k].ifa_addr = (struct sockaddr *)&g_six;
        g_list[k++].ifa_netmask = (struct sockaddr *)&g_six;
        g_list[k++].ifa_netmask = (struct sockaddr *)&g_mask;
        g_list[k++].ifa_addr = (struct sockaddr *)&g_addr[i];
        g_list[k].ifa_addr = (struct sockaddr *)&g_addr[i];
        g_list[k++].ifa_netmask = (struct sockaddr *)&g_mask;
    }
    for (int i = 0; i + 1 < k; i++) g_list[i].ifa_next = &g_list[i + 1];
    *out = k ? g_list : NULL;
    g_lists++;
    return 0;
}
static void fake_freeifaddrs(struct ifaddrs *list) { (void)list; g_lists--; }

static int rejected(const sn_prefix *t, size_t n, uint32_t host_order) {
    struct in_addr in = { htonl(host_order) };
    uint8_t a16[16];
    ex_a16(&in, a16);
    return sn_source_rejected(1, a16, t, n);
}

int main(void) {
    static const int sizes[] = { 1, 31, 32, 33, 40, MAX };
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
        size_t n = 0;
        char m[80];
        g_n = sizes[s];
        sn_prefix *t = ex_local_prefixes(&n);
        snprintf(m, sizeof m, "%d addresses: %d entries", g_n, g_n);
        CHECK(t != NULL && n == (size_t)g_n, m);
        int own = t != NULL, bcast = own, other = own;
        for (int i = 0; own && i < g_n; i++) {
            uint32_t net = 0x0a000000u | (uint32_t)i << 8;
            own = rejected(t, n, net | 5);
            bcast = bcast && rejected(t, n, net | 255);
            other = other && !rejected(t, n, net | 6);
        }
        snprintf(m, sizeof m, "%d addresses: each is rejected as a source", g_n);
        CHECK(own, m);
        snprintf(m, sizeof m, "%d addresses: and each subnet's broadcast", g_n);
        CHECK(bcast, m);
        snprintf(m, sizeof m, "%d addresses: and no other host", g_n);
        CHECK(other, m);
        count_free(t);
    }
    size_t n = 7;
    g_n = 0;
    CHECK(ex_local_prefixes(&n) == NULL && n == 7, "no address: no table");
    g_n = 3; g_fail_calloc = 1;
    CHECK(ex_local_prefixes(&n) == NULL && n == 7, "out of memory: no table");
    g_fail_calloc = 0; g_rc = -1;
    CHECK(ex_local_prefixes(&n) == NULL && n == 7, "getifaddrs fails: no table");
    CHECK(g_live == 0 && g_lists == 0, "and nothing is leaked");

    printf(failures ? "FAILED %d\n" : "all ok\n", failures);
    return failures != 0;
}
