/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* A link that goes away and returns, with a device's reply in flight: the C
 * client and the C device in one process, on a virtual clock, over a link with
 * a delay (#6).
 *
 * The link goes between the KCP acknowledgement of a command and its reply, so
 * the client has nothing outstanding and its liveness rule (transport 10.3)
 * does not end the session, while the device retransmits the reply into
 * nothing. Later replies wait behind that one segment. */
#include "shieldnet/sn_agent_dispatch.h"
#include "shieldnet/sn_client.h"
#include "shieldnet/sn_demux.h"
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"
#include "shieldnet/sn_source.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

#define TICK 10u      /* ms of the virtual clock per round */
#define PING 0x07
static const uint8_t PSK[32] = {0x11};
static const uint8_t DEVICE_ID[8] = {1,2,3,4,5,6,7,8};
static void fixed_rand(void *c, uint8_t *b, size_t n) { (void)c; memset(b, 0x42, n); }

/* ── the link: each direction delays a datagram by g_delay, or drops it ── */
typedef struct { uint8_t d[SN_WIRE_MTU]; size_t len; uint32_t due; } dgram;
typedef struct { dgram q[256]; int n; } pipe_t;
static pipe_t g_c2s, g_s2c;
static uint32_t g_now, g_delay;
static int g_up = 1;
static int g_s2c_budget = -1;   /* s2c datagrams still let through (-1: all) */
static sn_kcp_tuning g_tuning = SN_KCP_TUNING_DEFAULT;

static void put(pipe_t *p, const uint8_t *d, size_t n, int drop) {
    if (drop || !g_up || p->n == 256 || n > SN_WIRE_MTU) return;
    memcpy(p->q[p->n].d, d, n);
    p->q[p->n].len = n;
    p->q[p->n++].due = g_now + g_delay;
}
static int get(pipe_t *p, dgram *out) {
    if (p->n == 0 || (int32_t)(p->q[0].due - g_now) > 0) return 0;
    *out = p->q[0];
    memmove(&p->q[0], &p->q[1], (size_t)--p->n * sizeof p->q[0]);
    return 1;
}
static void c2s_send(void *c, const uint8_t *d, size_t n) { (void)c; put(&g_c2s, d, n, 0); }
static void s2c_send(void *c, const uint8_t *d, size_t n) {
    (void)c;
    int drop = g_s2c_budget == 0;
    if (g_s2c_budget > 0) g_s2c_budget--;
    put(&g_s2c, d, n, drop);
}

/* ── the two ends ── */
static sn_device dev; static sn_prefix local[1]; static sn_agent ag; static int g_bound;
static sn_client cli; static int g_replies;
static shieldnet_device_ops_t ops;
static uint8_t d_raw[2048], d_dec[2048], d_dcmp[2048], d_enc[2048];
static uint8_t c_carry[8192], c_raw[2048], c_dec[2048], c_dcmp[2048], c_enc[2048];

static int send_response(void *c, uint8_t kind, const uint8_t *body, size_t n) {
    (void)c;
    return sn_agent_respond(&ag, g_now, kind, body, n);
}
static void on_app(void *c, uint32_t t, const uint8_t *b, size_t n) {
    (void)c; (void)t; (void)b; (void)n; g_replies++;
}
static void v4m(uint8_t a[16], uint8_t last) {
    memset(a, 0, 16); a[10] = a[11] = 0xff; a[12] = 192; a[13] = 168; a[14] = 4; a[15] = last;
}

static void round_trip(void) {
    uint8_t src[16]; v4m(src, 2);
    dgram d;
    g_now += TICK;
    while (get(&g_c2s, &d)) {
        uint8_t out[SN_ADMIT_LEN > SN_RETRY_LEN ? SN_ADMIT_LEN : SN_RETRY_LEN];
        switch (sn_classify_datagram(SN_ROLE_DEVICE, d.d, d.len)) {
        case SN_CLASS_INIT:
            if (sn_handle_init(&dev, d.d, d.len, src, 5000, g_now, out) == SN_RETRY_LEN)
                s2c_send(NULL, out, SN_RETRY_LEN);
            break;
        case SN_CLASS_FINISH:
            if (sn_handle_finish(&dev, d.d, d.len, src, 5000, g_now, out) == SN_ADMIT_LEN)
                s2c_send(NULL, out, SN_ADMIT_LEN);
            break;
        default:
            sn_handle_envelope(&dev, d.d, d.len, src, 5000, g_now);
        }
        if (!g_bound && dev.primary.active) {
            sn_agent_init(&ag, &dev, &ops, d_raw, sizeof d_raw, d_dec, sizeof d_dec,
                          d_dcmp, sizeof d_dcmp, d_enc, sizeof d_enc);
            g_bound = 1;
        }
        while (g_bound && sn_agent_step(&ag, g_now, 0) > 0) {}
    }
    sn_device_tick(&dev, g_now, g_now);
    while (get(&g_s2c, &d)) sn_client_input(&cli, d.d, d.len, g_now);
    sn_client_tick(&cli, g_now);
}
static void run_ms(uint32_t ms) { for (uint32_t i = 0; i < ms; i += TICK) round_trip(); }

static void open_link(uint32_t delay) {
    memset(&g_c2s, 0, sizeof g_c2s); memset(&g_s2c, 0, sizeof g_s2c);
    g_now = 8000; g_delay = delay < 100 ? delay : 100; g_up = 1; g_s2c_budget = -1; g_bound = 0; g_replies = 0;
    uint8_t cs[32], ae[8] = {0,1,2,3,4,5,6,7}, kd[32], src[16];
    memset(cs, 0x22, 32);
    v4m(local[0].a16, 1); local[0].is_v4 = 1; local[0].bits = 24;
    sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(&dev, kd, DEVICE_ID, cs, ae, local, 1, g_now);
    dev.rand_fill = fixed_rand;
    sn_device_set_tuning(&dev, g_tuning);
    sn_device_locks_init(&dev);
    sn_device_set_send(&dev, s2c_send, NULL);
    memset(&ops, 0, sizeof ops);
    ops.send_response = send_response;
    sn_client_config cf;
    memset(&cf, 0, sizeof cf);
    memcpy(cf.psk, PSK, 32); memcpy(cf.device_id, DEVICE_ID, 8);
    v4m(src, 2);
    sn_canonical_source(src, 5000, cf.own_source);
    cf.conv = 0x0D7A6Eu; cf.rand_fill = fixed_rand;
    sn_client_init(&cli, &cf);
    sn_client_set_send(&cli, c2s_send, NULL);
    sn_client_set_app_buffers(&cli, c_carry, sizeof c_carry, c_raw, sizeof c_raw, c_dec, sizeof c_dec,
                              c_dcmp, sizeof c_dcmp, c_enc, sizeof c_enc);
    sn_client_set_on_app(&cli, on_app, NULL);
    sn_client_take_control_app_padded(&cli, PING, NULL, 0, g_now);
    run_ms(2000);
    g_delay = delay; /* admission has timers of its own: above, at most 100 ms */
    for (int i = 0; i < 20; i++) { /* round-trip samples, for rx_rto */
        sn_client_send_app_padded(&cli, PING, NULL, 0, g_now);
        run_ms(1000 + 2 * delay);
    }
}
static void close_link(void) {
    sn_client_free(&cli);
    sn_agent_end(&ag);
    sn_device_release_primary(&dev);
    sn_device_locks_free(&dev);
}

/* Takes the link down with a reply in flight and returns the device's RTO then,
 * or -1 if the reply could not be caught. */
static int lose_reply(void) {
    for (int i = 0; i < 50; i++) {
        int before = g_replies;
        g_s2c_budget = 1; /* the acknowledgement, and not the reply after it */
        sn_client_send_app_padded(&cli, PING, NULL, 0, g_now);
        run_ms(2 * g_delay + 3 * TICK);
        int caught = g_replies == before && ikcp_waitsnd(cli.sess.kcp) == 0 &&
                     ikcp_waitsnd(dev.primary.kcp) == 1;
        g_s2c_budget = -1;
        if (caught) { g_up = 0; return (int)dev.primary.kcp->rx_rto; }
        run_ms(3000 + 4 * g_delay + TICK); /* the reply arrives: try at another phase */
    }
    return -1;
}

typedef struct { int rto, xmit, dead_link, quiesced, commands, again; uint32_t stall; sn_client_state state; } result;
static result outage(uint32_t delay, uint32_t ms, int speaks) {
    result r;
    memset(&r, 0, sizeof r);
    open_link(delay);
    r.rto = lose_reply();
    run_ms(ms);
    if (dev.primary.active && dev.primary.kcp->nsnd_buf > 0)
        r.xmit = (int)iqueue_entry(dev.primary.kcp->snd_buf.next, struct IKCPSEG, node)->xmit;
    r.dead_link = (int)dev.primary.kcp->dead_link;
    r.quiesced = dev.primary.quiesced;
    g_up = 1;
    int before = g_replies;
    uint32_t back = g_now;
    while (g_replies == before && g_now - back < 900000u) {
        if (speaks && (g_now - back) / 1000 >= (uint32_t)r.commands) {
            sn_client_send_app_padded(&cli, PING, NULL, 0, g_now);
            r.commands++;
        }
        round_trip();
    }
    r.stall = g_now - back;
    run_ms(3000 + 4 * delay);
    before = g_replies;
    sn_client_send_app_padded(&cli, PING, NULL, 0, g_now);
    run_ms(1000 + 4 * delay);
    r.again = g_replies - before; /* a command after the reply is answered too */
    r.state = sn_client_get_state(&cli);
    printf("     (rto %d, outage %u s: %d transmissions, quiesced %d; next reply after %.2f s, "
           "%d commands, client state %d)\n", r.rto, (unsigned)(ms / 1000), r.xmit, r.quiesced,
           r.stall / 1000.0, r.commands, (int)r.state);
    close_link();
    return r;
}

/* The longest wait of a client that only listens, after outages from ms to 2.4 s
 * more: past the cap, about the cap. -1 when one was not as it should be. */
static int worst(int nodelay, uint32_t delay, uint32_t ms) {
    int max = 0;
    g_tuning.nodelay = nodelay;
    for (int i = 0; i < 25; i++) {
        result r = outage(delay, ms + 100u * (uint32_t)i, 0);
        if (r.rto <= 0 || r.quiesced || r.again != 1) max = -1;
        if (max >= 0 && (int)r.stall > max) max = (int)r.stall;
    }
    g_tuning.nodelay = 1;
    printf("     (nodelay %d: longest wait %d ms)\n", nodelay, max);
    return max;
}

/* The same from the other end: the link goes before a command of the client's
 * leaves, so it is the client that retransmits. */
static result outage_client(uint32_t delay, uint32_t ms) {
    result r;
    memset(&r, 0, sizeof r);
    open_link(delay);
    r.rto = (int)cli.sess.kcp->rx_rto;
    g_up = 0;
    sn_client_send_app_padded(&cli, PING, NULL, 0, g_now);
    run_ms(ms);
    g_up = 1;
    int before = g_replies;
    uint32_t back = g_now;
    while (g_replies == before && sn_client_get_state(&cli) == SN_CLIENT_ESTABLISHED) round_trip();
    r.stall = g_now - back;
    r.state = sn_client_get_state(&cli);
    printf("     (client's rto %d, outage %.1f s: answered after %.2f s, client state %d)\n",
           r.rto, ms / 1000.0, r.stall / 1000.0, (int)r.state);
    close_link();
    return r;
}

int main(void) {
    if (sodium_init() < 0) { printf("sodium\n"); return 1; }
    result r;

#ifdef SN_TEST_DEAD_LINK
    (void)outage_client; (void)worst;
    /* A build that defines SN_KCP_DEAD_LINK: the session quiesces there. */
    r = outage(10, 60000, 1);
    CHECK(r.rto > 0 && r.dead_link == SN_TEST_DEAD_LINK && r.xmit == SN_TEST_DEAD_LINK && r.quiesced &&
          r.state == SN_CLIENT_ESTABLISHED && r.stall <= 2000 && r.again == 1,
          "#6: SN_KCP_DEAD_LINK is the build's");
#else
    /* Not yet quiesced: the segment's own timer ends the stall. */
    r = outage(10, 60000, 1);
    CHECK(r.rto > 0 && !r.quiesced && r.state == SN_CLIENT_ESTABLISHED && r.stall <= 2000 && r.again == 1,
          "#6 claim 1: after 60 s the next reply comes within 2 s");
    r = outage(50, 60000, 1);
    CHECK(r.rto > 0 && !r.quiesced && r.state == SN_CLIENT_ESTABLISHED && r.stall <= 2000 && r.again == 1,
          "#6 claim 1: the same at an RTO of about 100 ms");
    r = outage(90, 40000, 1);
    CHECK(r.rto >= 180 && !r.quiesced && r.state == SN_CLIENT_ESTABLISHED && r.stall <= 2000 && r.again == 1,
          "#6: after 40 s at an RTO of about 200 ms");
    r = outage(10, 120000, 0);
    CHECK(r.rto > 0 && !r.quiesced && r.stall <= 2000 && r.again == 1,
          "#6: after 120 s, for a client that only listens");

    r = outage(90, 300000, 1);
    CHECK(r.rto >= 180 && r.state == SN_CLIENT_ESTABLISHED && r.stall <= 2000 && r.again == 1,
          "#6 claim 2: after 300 s at an RTO of about 200 ms");
    r = outage(10, 200000, 1);
    CHECK(r.rto > 0 && r.quiesced && r.xmit == r.dead_link && r.state == SN_CLIENT_ESTABLISHED &&
          r.stall <= 2000 && r.again == 1,
          "#6 claim 3: the session quiesces on a dead link, and resumes");

    /* When it quiesces: 96 transmissions, 1.5 s apart once at the cap. */
    r = outage(10, 128000, 1);
    CHECK(r.rto > 0 && !r.quiesced && r.stall <= 2000,
          "#6: after 128 s not yet quiesced");
    r = outage(10, 136000, 1);
    CHECK(r.rto > 0 && r.quiesced, "#6: after 136 s quiesced");

    /* The cap, 1.5 s, at each nodelay. */
    int w = worst(1, 10, 60000);
    CHECK(w >= 1300 && w <= 1700, "#6: the longest wait is about the cap, nodelay 1");
    w = worst(0, 10, 60000);
    CHECK(w >= 1300 && w <= 1700, "#6: the same, nodelay 0");
    w = worst(2, 50, 60000);
    CHECK(w >= 1300 && w <= 1700, "#6: the same, nodelay 2 at an RTO of about 100 ms");

    /* Below the cap the backoff is as it was: 2 s at an RTO of 30 ms take nine
     * transmissions. */
    r = outage(10, 2000, 1);
    CHECK(r.rto > 0 && r.xmit <= 9, "#6 guard: a segment still backs off");
    /* An RTO above the cap is not cut to it: no retransmission sooner than a
     * round trip takes. */
    r = outage(1000, 20000, 1);
    CHECK(r.rto > 2000 && r.xmit <= 20000 / r.rto + 1,
          "#6 guard: an RTO above the cap is kept");

    /* The client's own stream, inside its 10 s liveness limit. */
    r = outage_client(10, 9000);
    CHECK(r.state == SN_CLIENT_ESTABLISHED && r.stall <= 1000,
          "#6: a command sent into an outage of 9 s is answered before the client gives up");
#endif

    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    printf("all outage cases pass\n");
    return 0;
}
