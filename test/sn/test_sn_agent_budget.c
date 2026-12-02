/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Message layer 8 item 2: sn_agent_step ends a partly read message
 * SN_MID_FRAME_BUDGET_MS after its first octet whatever its timeout, without
 * spinning, and a step that has read nothing keeps its timeout.
 *
 * Every case has a device of its own and runs in a thread of its own, at the
 * same time as the others: each takes about the budget. */
#define _POSIX_C_SOURCE 200809L /* clock_gettime */

#include "shieldnet/sn_agent_dispatch.h"
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"
#include "shieldnet/sn_replay.h"

#include "client_helper.h"
#include "ikcp.h"
#include "protocol.h"
#include "shieldnet_os.h"
#ifdef SN_EARLY_WAKE_MS
#include "os_fail.h"
#endif

#include <pthread.h>
#include <sodium.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

#define BUDGET SN_MID_FRAME_BUDGET_MS
#define SLACK  1500u   /* a loaded machine */

static const uint8_t PSK[32] = {0x11};
static const uint8_t DEVICE_ID[8] = {1,2,3,4,5,6,7,8};
static void frand(void*x,uint8_t*b,size_t n){(void)x;memset(b,0x42,n);}
static void nosend(void*x,const uint8_t*b,size_t l){(void)x;(void)b;(void)l;}

enum { NOTHING, WAKE, REST, END, QUIET_END };

typedef struct {
    const char *what;
    int timeout_ms;
    int octets;                /* of the message fed before the step */
    int then; uint32_t at_ms;  /* what happens, and when */
    int want; uint32_t want_min, want_max;
    int spins;                 /* timeout 0 polls: CPU time not checked */
    /* filled by run */
    int rc; uint32_t took; double cpu;
    sn_device dev; sn_prefix local[1]; sn_agent ag; ikcpcb *ck;
    uint8_t k_kcp[32]; sn_sender seq;
    uint8_t env[2048]; size_t env_len; uint8_t src[16];
    uint8_t msg[PROTOCOL_HEADER_SIZE + 64];
    shieldnet_device_ops_t ops;
    uint8_t raw[1024], dec[1024], decomp[1024], enc[1024];
} test_case;

static int cli_out(const char *buf, int len, ikcpcb *k, void *u) {
    test_case *t = u; (void)k;
    uint64_t s; sn_sender_alloc(&t->seq, &s);
    sn_seal(t->k_kcp, 1, s, (const uint8_t *)buf, (size_t)len, t->env, &t->env_len);
    return 0;
}

static sn_env_result feed(test_case *t, const uint8_t *p, int n, uint32_t ts) {
    ikcp_send(t->ck, (const char *)p, n);
    ikcp_update(t->ck, ts);
    return sn_handle_envelope(&t->dev, t->env, t->env_len, t->src, 5000, shieldnet_os_now_ms());
}

static int send_response(void *ctx, uint8_t kind, const uint8_t *body, size_t len) {
    test_case *t = ctx;
    return sn_agent_respond(&t->ag, shieldnet_os_now_ms(), kind, body, len);
}

static int setup(test_case *t) {
    memset(t->src, 0, 16); t->src[10] = t->src[11] = 0xff;
    t->src[12] = 192; t->src[13] = 168; t->src[14] = 4; t->src[15] = 2;
    sn_prefix *loc = t->local;
    memcpy(loc[0].a16, t->src, 16); loc[0].a16[15] = 1; loc[0].is_v4 = 1; loc[0].bits = 24;
    uint8_t cs[32]; memset(cs, 0x22, 32);
    uint8_t ae[8] = {0,1,2,3,4,5,6,7}, kd[32];
    uint32_t now = shieldnet_os_now_ms();
    sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(&t->dev, kd, DEVICE_ID, cs, ae, loc, 1, now);
    t->dev.rand_fill = frand;
    sn_device_locks_init(&t->dev);
    sn_device_set_send(&t->dev, nosend, NULL);

    uint8_t nonce[24], mac[16], init[SN_INIT_LEN], r[SN_RETRY_LEN], fin[SN_FINISH_LEN], adm[SN_ADMIT_LEN];
    memset(nonce, 0xAB, 24);
    sn_init_mac(t->dev.k_req, nonce, DEVICE_ID, mac);
    sn_encode_init(nonce, DEVICE_ID, mac, init);
    sn_handle_init(&t->dev, init, SN_INIT_LEN, t->src, 5000, now, r);
    uint8_t ecp[32]; memset(ecp, 7, 32);
    ch_finish(PSK, DEVICE_ID, nonce, r, ecp, fin, NULL);
    sn_handle_finish(&t->dev, fin, SN_FINISH_LEN, t->src, 5000, now, adm);
    uint8_t k_c2s[32], k_s2c[32], kks2c[32];
    ch_session_from(PSK, DEVICE_ID, nonce, r, ecp, adm, k_c2s, k_s2c, t->k_kcp, kks2c);
    sn_sender_init(&t->seq);
    t->ck = ikcp_create(0xABCD1234u, t);
    ikcp_setoutput(t->ck, cli_out);
    ikcp_setmtu(t->ck, SN_WIRE_MTU - SN_ENVELOPE_LEN);
    ikcp_nodelay(t->ck, 1, 20, 2, 1);
    t->ck->stream = 1;

    /* Two PINGs: the first, whole, promotes the session; the second is cut. */
    const uint8_t zeros[64] = {0};
    for (uint64_t num = 1; num <= 2; num++) {
        uint8_t aad[PROTOCOL_HEADER_SIZE], nn[CRYPTO_NONCE_SIZE];
        uint8_t plain[sizeof t->msg - PROTOCOL_HEADER_SIZE - CRYPTO_OVERHEAD];
        size_t ol = 0;
        memcpy(plain, zeros, sizeof plain);
        protocol_marshal_aad(sizeof plain + CRYPTO_OVERHEAD, 0, 0x07, num, aad);
        protocol_nonce_from_msgnum(num, nn);
        memcpy(t->msg, aad, sizeof aad);
        crypto_encrypt(k_c2s, nn, plain, sizeof plain, aad, sizeof aad,
                       t->msg + PROTOCOL_HEADER_SIZE, &ol);
        if (num == 1 && feed(t, t->msg, (int)sizeof t->msg, 1000) != SN_ENV_PROMOTED) return -1;
    }
    memset(&t->ops, 0, sizeof t->ops);
    t->ops.ctx = t; t->ops.send_response = send_response;
    if (sn_agent_init(&t->ag, &t->dev, &t->ops, t->raw, sizeof t->raw, t->dec, sizeof t->dec,
                      t->decomp, sizeof t->decomp, t->enc, sizeof t->enc) != 0) return -1;
    if (sn_agent_step(&t->ag, shieldnet_os_now_ms(), 500) != 1) return -1;
    /* Left over from the promotion's own signal: the step below waits afresh. */
    shieldnet_signal_wait(t->dev.data_ready, 0);
    return t->octets > 0 && feed(t, t->msg, t->octets, 1200) != SN_ENV_ESTABLISHED ? -1 : 0;
}

static void *later(void *arg) {
    test_case *t = arg;
    shieldnet_os_sleep_ms(t->at_ms);
    if (t->then == WAKE) shieldnet_signal_post(t->dev.data_ready);
    if (t->then == REST) feed(t, t->msg + t->octets, (int)sizeof t->msg - t->octets, 1400);
    if (t->then == END)  sn_device_end_primary(&t->dev, t->ag.io_st.gen);
    if (t->then == QUIET_END) { /* the session is another one, and nothing wakes the step */
        shieldnet_mutex_lock(t->dev.kcp_lock, SHIELDNET_OS_WAIT_FOREVER);
        shieldnet_crit_enter(&t->dev.rec_lock);
        t->dev.primary.generation = ++t->dev.promo_gen;
        shieldnet_crit_exit(&t->dev.rec_lock);
        shieldnet_mutex_unlock(t->dev.kcp_lock);
    }
    return NULL;
}

static double cpu_ms(void) {
#ifdef _WIN32
    return 0;
#else
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
#endif
}

static void *run(void *arg) {
    test_case *t = arg;
    if (setup(t) != 0) { t->rc = -99; return NULL; }
    pthread_t th;
    int threaded = t->then != NOTHING && pthread_create(&th, NULL, later, t) == 0;
    double cpu = cpu_ms();
    uint32_t t0 = shieldnet_os_now_ms();
    t->rc = sn_agent_step(&t->ag, t0, t->timeout_ms);
    t->took = shieldnet_os_now_ms() - t0;
    t->cpu = cpu_ms() - cpu;
    if (threaded) pthread_join(th, NULL);
    sn_agent_end(&t->ag);
    sn_device_release_primary(&t->dev);
    ikcp_release(t->ck);
    sn_device_locks_free(&t->dev);
    return NULL;
}

/* WAKE, 4 s after the budget, only ends a step that would otherwise never
 * return, so that its case fails instead of hanging. */
static test_case cases[] = {
    { .what = "#7 claim 1: timeout -1, half a header", .timeout_ms = -1, .octets = 10,
      .then = WAKE, .at_ms = BUDGET + 4000, .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 claim 1: timeout -1, a header and no body", .timeout_ms = -1, .octets = PROTOCOL_HEADER_SIZE,
      .then = WAKE, .at_ms = BUDGET + 4000, .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 claim 1: timeout -1, half a body", .timeout_ms = -1, .octets = PROTOCOL_HEADER_SIZE + 30,
      .then = WAKE, .at_ms = BUDGET + 4000, .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 claim 2: timeout 9000", .timeout_ms = 9000, .octets = 10,
      .then = WAKE, .at_ms = BUDGET + 4000, .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 claim 2: timeout 60000", .timeout_ms = 60000, .octets = 10,
      .then = WAKE, .at_ms = BUDGET + 4000, .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 claim 3: nothing read, timeout 300", .timeout_ms = 300,
      .want = 0, .want_min = 290, .want_max = 300 + SLACK },
    { .what = "#7 claim 3: nothing read, timeout -1 outlasts the budget", .timeout_ms = -1,
      .then = END, .at_ms = BUDGET + 2000, .want = -1, .want_min = BUDGET + 1900, .want_max = BUDGET + 2000 + SLACK },
    { .what = "#7 claim 3: nothing read, timeout 12000 outlasts the budget", .timeout_ms = (int)BUDGET + 2000,
      .want = 0, .want_min = BUDGET + 1900, .want_max = BUDGET + 2000 + SLACK },
    { .what = "#7 guard: timeout 100, the budget is not cut short", .timeout_ms = 100, .octets = 10,
      .want = -1, .want_min = BUDGET - 200, .want_max = BUDGET + SLACK },
    { .what = "#7 guard: timeout -1, the rest arrives in time", .timeout_ms = -1, .octets = 10,
      .then = REST, .at_ms = 3000, .want = 1, .want_min = 2900, .want_max = 3000 + SLACK },
    { .what = "#7 guard: timeout 100, the rest arrives in time", .timeout_ms = 100, .octets = 10,
      .then = REST, .at_ms = 3000, .want = 1, .want_min = 2900, .want_max = 3000 + SLACK },
    /* A timeout shorter than what is left of the budget is kept: the step looks
     * at the session after each wait, so it returns soon after its end. */
    { .what = "#7 guard: timeout 100 is not stretched to the budget", .timeout_ms = 100, .octets = 10,
      .then = QUIET_END, .at_ms = 1000, .want = -1, .want_min = 900, .want_max = 1000 + SLACK },
    { .what = "#7 guard: nor is timeout 0", .timeout_ms = 0, .octets = 10, .spins = 1,
      .then = QUIET_END, .at_ms = 1000, .want = -1, .want_min = 900, .want_max = 1000 + SLACK },
};
#define N (sizeof cases / sizeof cases[0])

int main(void) {
    if (sodium_init() < 0) { printf("sodium\n"); return 1; }
#ifdef SN_EARLY_WAKE_MS
    os_early_ms = SN_EARLY_WAKE_MS;
#endif
    pthread_t th[N];
    for (size_t i = 0; i < N; i++)
        if (pthread_create(&th[i], NULL, run, &cases[i]) != 0) { printf("FAIL thread\n"); return 1; }
    for (size_t i = 0; i < N; i++) {
        test_case *t = &cases[i];
        pthread_join(th[i], NULL);
        printf("     (step returned %d after %u ms, %.0f ms of CPU)\n", t->rc, (unsigned)t->took, t->cpu);
        CHECK(t->rc == t->want && t->took >= t->want_min && t->took <= t->want_max, t->what);
        CHECK(t->spins || t->cpu < 500, "#7: without busy waiting");
    }
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    printf("all mid-frame budget cases pass\n");
    return 0;
}
