/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* vendor/ikcp.c's acknowledgement list (ikcp.h, modification 6): one entry per
 * sn, at most rcv_wnd entries whatever arrives between two flushes, and every
 * segment the receiver holds still acknowledged, by its entry or by una. */
#include "shieldnet/sn_device.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

#define MTU (SN_WIRE_MTU - SN_ENVELOPE_LEN)
#define CONV 0x11223344u
#define CMD_PUSH 81
#define CMD_ACK  82

/* Every datagram one KCP emits, in order. */
typedef struct { uint8_t dg[128][SN_WIRE_MTU]; int len[128]; int n; } outbox;
static int out_cb(const char *buf, int len, ikcpcb *k, void *user) {
    outbox *o = user;
    (void)k;
    if (o->n < 128) { memcpy(o->dg[o->n], buf, (size_t)len); o->len[o->n] = len; }
    o->n++;
    return 0;
}

static ikcpcb *make_kcp(outbox *o, int rcv_wnd) {
    sn_kcp_tuning t = (sn_kcp_tuning)SN_KCP_TUNING_DEFAULT;
    ikcpcb *k = ikcp_create(CONV, o);
    memset(o, 0, sizeof *o);
    ikcp_setmtu(k, MTU);
    ikcp_nodelay(k, t.nodelay, t.interval, t.resend, t.nc);
    k->stream = 1;
    ikcp_wndsize(k, t.snd_wnd, rcv_wnd);
    ikcp_setoutput(k, out_cb);
    return k;
}

static void le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* One PUSH segment of one octet, as a datagram of its own. */
static int push_seg(ikcpcb *k, uint32_t sn, uint32_t ts) {
    uint8_t b[25];
    memset(b, 0, sizeof b);
    le32(b, CONV); b[4] = CMD_PUSH; b[6] = 128;
    le32(b + 8, ts); le32(b + 12, sn); le32(b + 20, 1);
    return ikcp_input(k, (const char *)b, (long)sizeof b);
}

static int recv_all(ikcpcb *k) {
    char buf[SN_WIRE_MTU];
    int total = 0, n;
    while ((n = ikcp_recv(k, buf, (int)sizeof buf)) > 0) total += n;
    return total;
}

/* The ACK segments in an outbox. Counts them all; *una is the last one's una,
 * and with `seen`, seen[i] counts those for sn base + i. */
static int acks(const outbox *o, uint32_t *una, uint32_t base, int *seen, int n_seen) {
    int total = 0;
    if (seen) memset(seen, 0, (size_t)n_seen * sizeof *seen);
    for (int d = 0; d < o->n && d < 128; d++) {
        for (int off = 0; off + 24 <= o->len[d]; ) {
            const uint8_t *s = o->dg[d] + off;
            if (s[4] == CMD_ACK) {
                uint32_t i = rd32(s + 12) - base;
                total++;
                if (una) *una = rd32(s + 16);
                if (seen && i < (uint32_t)n_seen) seen[i]++;
            }
            off += 24 + (int)rd32(s + 20);
        }
    }
    return total;
}

static int in_list(const ikcpcb *k, uint32_t sn, uint32_t *ts) {
    int n = 0;
    for (IUINT32 i = 0; i < k->ackcount; i++) {
        if (k->acklist[i * 2] == sn) { n++; if (ts) *ts = k->acklist[i * 2 + 1]; }
    }
    return n;
}

static outbox oa, ob;

/* xorshift: a fixed sequence, so a failing run replays. */
static uint32_t g_rnd = 2463534242u;
static uint32_t rnd(void) { g_rnd ^= g_rnd << 13; g_rnd ^= g_rnd >> 17; g_rnd ^= g_rnd << 5; return g_rnd; }

/* Deliver what `from` emitted to `to`, dropping `loss` percent. */
static void deliver(outbox *o, ikcpcb *to, uint32_t loss) {
    for (int d = 0; d < o->n && d < 128; d++) {
        if (rnd() % 100 >= loss) ikcp_input(to, (const char *)o->dg[d], o->len[d]);
    }
    o->n = 0;
}

int main(void) {
    enum { W = 8 };
    uint32_t una = 0, ts = 0;

    /* ── copies of segments already delivered: one entry each ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_update(k, 1000);
        oa.n = 0;
        for (int c = 0; c < 400; c++)
            for (uint32_t sn = 0; sn < W; sn++) push_seg(k, sn, 900 + (uint32_t)c);
        printf("     (3200 segments: ackcount %u, ackblock %u)\n",
               (unsigned)k->ackcount, (unsigned)k->ackblock);
        CHECK(k->ackcount == W, "400 copies of 8 segments leave 8 entries");
        CHECK(k->ackblock <= W, "the list's allocation does not grow with the copies");
        CHECK(in_list(k, 3, &ts) == 1 && ts == 900 + 399, "an entry keeps the newest ts");
        push_seg(k, 3, 950);
        CHECK(in_list(k, 3, &ts) == 1 && ts == 900 + 399, "an older copy does not bring its ts back");
        CHECK(recv_all(k) == W, "each segment was delivered once");
        ikcp_update(k, 1020);
        int seen[W];
        int n = acks(&oa, &una, 0, seen, W), once = 1;
        for (int i = 0; i < W; i++) once = once && seen[i] == 1;
        CHECK(n == W && once && una == W, "the flush sends one acknowledgement each, una 8");
        CHECK(oa.n == (W * 24 + MTU - 1) / MTU, "in as few datagrams as they need");
        CHECK(k->ackcount == 0, "and the list is empty after it");
        /* a retransmission of a delivered segment is acknowledged again */
        oa.n = 0;
        push_seg(k, 5, 1030);
        ikcp_update(k, 1040);
        n = acks(&oa, &una, 5, seen, 1);
        CHECK(n == 1 && seen[0] == 1 && una == W, "a later copy is acknowledged again");
        ikcp_release(k);
    }

    /* ── many different sn below rcv_nxt ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_update(k, 1000);
        for (uint32_t sn = 0; sn < 500; sn++) { push_seg(k, sn, sn); recv_all(k); }
        CHECK(k->rcv_nxt == 500 && k->ackcount == W, "500 segments in order: 8 entries");
        for (uint32_t sn = 0; sn < 500; sn++) push_seg(k, 499 - sn, sn);
        for (uint32_t i = 1; i < 2000; i++) push_seg(k, 0u - i, i);   /* far below */
        CHECK(k->ackcount == W && k->ackblock <= W, "and no more for sn below rcv_nxt");

        /* ── in a full list the parked segments still get their entries ── */
        for (uint32_t sn = 501; sn < 500 + W; sn++) push_seg(k, sn, 7000 + sn);
        int all = 1;
        for (uint32_t sn = 501; sn < 500 + W; sn++) all = all && in_list(k, sn, &ts) == 1 && ts == 7000 + sn;
        CHECK(all && k->ackcount == W && k->nrcv_buf == W - 1,
              "every out-of-order segment has its entry, in place of one una covers");
        oa.n = 0;
        ikcp_update(k, 1020);
        int seen[W];
        int n = acks(&oa, &una, 500, seen, W);
        all = seen[0] == 0;
        for (int i = 1; i < W; i++) all = all && seen[i] == 1;
        CHECK(n == W && all && una == 500, "and its acknowledgement in the flush");

        /* ── a list full of parked segments, and one una covers comes again ── */
        push_seg(k, 500 + W, 1);  /* outside the window: no entry */
        CHECK(k->ackcount == 0, "a segment outside the window has no entry");
        for (uint32_t sn = 501; sn < 500 + W; sn++) push_seg(k, sn, 8000);
        push_seg(k, 499, 8000);
        push_seg(k, 498, 8000);
        CHECK(k->ackcount == W && in_list(k, 498, NULL) == 0, "a full list takes no more below rcv_nxt");
        all = 1;
        for (uint32_t sn = 501; sn < 500 + W; sn++) all = all && in_list(k, sn, NULL) == 1;
        CHECK(all, "and loses none at or above it");
        push_seg(k, 500, 8001);   /* closes the gap */
        CHECK(k->rcv_nxt == 500 + W && in_list(k, 500, NULL) == 1, "the segment that closes the gap is taken");
        CHECK(recv_all(k) == W, "and everything is delivered");
        ikcp_release(k);
    }

    /* ── the receive queue full: the parked segments start at rcv_nxt ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_update(k, 1000);
        push_seg(k, 0, 1);
        push_seg(k, 0, 2);
        CHECK(k->ackcount == 1 && in_list(k, 0, &ts) == 1 && ts == 2, "two copies of one segment: one entry");
        for (uint32_t sn = 1; sn < 2 * W; sn++) push_seg(k, sn, 1);
        int all = k->rcv_nxt == W && k->nrcv_buf == W;
        for (uint32_t sn = W; sn < 2 * W; sn++) all = all && in_list(k, sn, NULL) == 1;
        CHECK(all && k->ackcount == W, "a full list and queue: each parked segment has its entry");
        ikcp_release(k);
    }

    /* ── sn past the 32-bit wrap ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_update(k, 1000);
        k->rcv_nxt = 0u - W;
        for (uint32_t i = 0; i < W; i++) { push_seg(k, 0u - W + i, 1); recv_all(k); }
        for (uint32_t sn = 1; sn < W; sn++) push_seg(k, sn, 1);
        int all = k->rcv_nxt == 0;
        for (uint32_t sn = 1; sn < W; sn++) all = all && in_list(k, sn, NULL) == 1;
        CHECK(all && k->ackcount == W, "sn wraps: the entries una covers give their place");
        ikcp_release(k);
    }

    /* ── a window lowered under a full list: refused, not lost ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_update(k, 1000);
        for (uint32_t sn = 1; sn < W; sn++) push_seg(k, sn, 1);
        ikcp_wndsize(k, 0, 2);
        push_seg(k, 0, 1);
        CHECK(k->rcv_nxt == 0 && k->ackcount == W - 1 && in_list(k, 0, NULL) == 0,
              "no entry for it, so the segment is not taken");
        ikcp_update(k, 1020);
        push_seg(k, 0, 2);
        CHECK(k->rcv_nxt >= 1 && in_list(k, 0, NULL) == 1, "its retransmission is");
        ikcp_release(k);
    }

    /* ── with an out-of-order budget, a refused segment has no entry and one
     *    already held keeps its own ── */
    {
        ikcpcb *k = make_kcp(&oa, W);
        ikcp_ooo_budget(k, 2);
        ikcp_update(k, 1000);
        push_seg(k, 2, 1); push_seg(k, 3, 1);
        for (int c = 0; c < 100; c++) { push_seg(k, 4, 1); push_seg(k, 2, 1); }
        CHECK(k->ackcount == 2 && in_list(k, 4, NULL) == 0 && k->nrcv_buf == 2,
              "over the budget: refused without an entry");
        push_seg(k, 0, 1); push_seg(k, 1, 1);
        CHECK(k->rcv_nxt == 4 && k->ackcount == 4, "the segments that close the gap are taken");
        ikcp_release(k);
    }

    /* ── a flight larger than rcv_wnd, every acknowledgement of it lost ── */
    {
        ikcpcb *a = make_kcp(&oa, 32), *b = make_kcp(&ob, W);
        char seg[SN_WIRE_MTU];
        memset(seg, 'x', sizeof seg);
        for (int i = 0; i < 24; i++) ikcp_send(a, seg, (int)a->mss);
        uint32_t t = 1000;
        int got = 0, bound = 1;
        ikcp_update(b, t);
        for (int i = 0; i < 40 && got < 24 * (int)a->mss; i++, t += 20) {
            ikcp_update(a, t);
            for (int d = 0; d < oa.n && d < 128; d++) {
                ikcp_input(b, (const char *)oa.dg[d], oa.len[d]);
                bound = bound && b->ackcount <= W;
                got += recv_all(b);
            }
            oa.n = 0;
            ikcp_update(b, t);
            ob.n = 0;                             /* the acknowledgements are lost */
        }
        CHECK(got == 24 * (int)a->mss && ikcp_waitsnd(a) == 24, "24 segments delivered, none acknowledged");
        CHECK(bound, "the list never passed rcv_wnd");
        for (int i = 0; i < 2000 && ikcp_waitsnd(a) > 0; i++, t += 20) {
            ikcp_update(a, t); deliver(&oa, b, 0);
            bound = bound && b->ackcount <= W;
            ikcp_update(b, t); deliver(&ob, a, 0);
        }
        CHECK(ikcp_waitsnd(a) == 0 && bound, "their retransmissions are acknowledged");
        ikcp_release(a); ikcp_release(b);
    }

    /* ── a lossy transfer in both directions ── */
    {
        ikcpcb *a = make_kcp(&oa, 4 * W), *b = make_kcp(&ob, W);
        char seg[SN_WIRE_MTU], buf[SN_WIRE_MTU];
        uint32_t t = 1000;
        int sent[2] = {0, 0}, got[2] = {0, 0}, ok = 1, bound = 1;
        enum { N = 300 };
        for (int i = 0; i < 30000 && (got[0] < N || got[1] < N || ikcp_waitsnd(a) || ikcp_waitsnd(b)); i++, t += 10) {
            ikcpcb *from[2] = { a, b }, *to[2] = { b, a };
            for (int s = 0; s < 2; s++) {
                while (sent[s] < N && ikcp_waitsnd(from[s]) < 24) {
                    memset(seg, sent[s]++ & 0xff, sizeof seg);
                    ikcp_send(from[s], seg, (int)from[s]->mss);
                }
                int n;
                while ((n = ikcp_recv(to[s], buf, (int)sizeof buf)) > 0) {
                    ok = ok && n == (int)to[s]->mss && (uint8_t)buf[0] == (got[s] & 0xff) &&
                         (uint8_t)buf[n - 1] == (got[s] & 0xff);
                    got[s]++;
                }
            }
            ikcp_update(a, t); deliver(&oa, b, 20);
            ikcp_update(b, t); deliver(&ob, a, 20);
            bound = bound && a->ackcount <= 4 * W && b->ackcount <= W;
        }
        printf("     (%u ms, dead link %d/%d)\n", (unsigned)(t - 1000), (int)a->state, (int)b->state);
        CHECK(got[0] == N && got[1] == N && ok, "20% loss: every byte arrives, in order");
        CHECK(ikcp_waitsnd(a) == 0 && ikcp_waitsnd(b) == 0 && bound, "and is acknowledged, within the bound");
        ikcp_release(a); ikcp_release(b);
    }

    printf(failures ? "FAILED %d\n" : "all ok\n", failures);
    return failures != 0;
}
