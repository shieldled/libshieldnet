/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The client session against the real C device, in one process.
 *
 * The session is tested on its own, without the §7 state machine, so the
 * state machine is built on something already known to carry bytes. The
 * admission is driven with client_helper.h, and the two ends are wired to
 * each other's inputs rather than to a socket. */
#include "shieldnet/sn_client_session.h"
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"

#include "client_helper.h"

#include <limits.h>
#include <signal.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The buffer sn_client_session_input opens a datagram in, and whether it has
 * been wiped since it last held plaintext. */
static const void *g_plain; static int g_plain_wiped;
static void spy_memzero(void *p, size_t n) {
    sodium_memzero(p, n);
    if (p == g_plain && n == SN_WIRE_MTU) g_plain_wiped = 1;
}
static int spy_open(sn_replay_window *w, const uint8_t key[32], int c2s, const uint8_t *dg,
                    size_t len, uint8_t *out, size_t *out_len, uint64_t *seq) {
    g_plain = out; g_plain_wiped = 0;
    return sn_replay_open(w, key, c2s, dg, len, out, out_len, seq);
}
#define sodium_memzero spy_memzero
#define sn_replay_open spy_open
#include "../../src/sn_client_session.c"
#undef sodium_memzero
#undef sn_replay_open

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

static uint8_t PSK[32];
static uint8_t DEVICE_ID[8] = {1,2,3,4,5,6,7,8};
static const uint16_t PORT = 5000;

static void v4mapped(uint8_t a[16], uint8_t b, uint8_t c, uint8_t d, uint8_t e) {
    memset(a, 0, 16); a[10]=0xff; a[11]=0xff; a[12]=b; a[13]=c; a[14]=d; a[15]=e;
}
static void fixed_rand(void *ctx, uint8_t *buf, size_t n) { (void)ctx; memset(buf, 0x42, n); }

/* ── the wire between the two ends, as two one-slot mailboxes ── */
static uint8_t g_to_device[2048]; static size_t g_to_device_len;
static uint8_t g_to_client[2048]; static size_t g_to_client_len;

static void client_sends(void *ctx, const uint8_t *dg, size_t len) {
    (void)ctx;
    if (len <= sizeof g_to_device) { memcpy(g_to_device, dg, len); g_to_device_len = len; }
}
static void device_sends(void *ctx, const uint8_t *dg, size_t len) {
    (void)ctx;
    if (len <= sizeof g_to_client) { memcpy(g_to_client, dg, len); g_to_client_len = len; }
}

static uint8_t g_got[2048]; static size_t g_got_len; static int g_got_count;
static void on_msg(void *ctx, const uint8_t *msg, size_t len) {
    (void)ctx;
    if (len <= sizeof g_got) { memcpy(g_got, msg, len); g_got_len = len; }
    g_got_count++;
    g_plain_wiped = 0;
}
static void on_msg_free(void *ctx, const uint8_t *msg, size_t len) {
    on_msg(NULL, msg, len);
    sn_client_session_free(ctx);
}

/* ikcp's allocator seam, failing after a budget: how ikcp_send's OOM return
 * (-2 after part of the message is queued) is reached without a real OOM. */
static int g_alloc_budget = -1;   /* < 0: unlimited */
static void *budget_malloc(size_t n) {
    if (g_alloc_budget == 0) return NULL;
    if (g_alloc_budget > 0) g_alloc_budget--;
    return malloc(n);
}

/* What a SIGABRT prints before it ends the program. */
static const char *g_abort_msg;
static void on_abort(int sig) {
    (void)sig;
    ssize_t w = write(1, g_abort_msg, strlen(g_abort_msg)); (void)w;
    _exit(1);
}

static void no_send(void *ctx, const uint8_t *dg, size_t len) { (void)ctx; (void)dg; (void)len; }
static int no_output(const char *b, int l, ikcpcb *k, void *u) { (void)b; (void)l; (void)k; (void)u; return 0; }

/* A bare KCP receiver, and a PUSH segment (cmd 81, frg 0) of len octets for it. */
#define RX_CONV 0x55u
static ikcpcb *bare_receiver(void) {
    ikcpcb *k = ikcp_create(RX_CONV, NULL);
    ikcp_setoutput(k, no_output);
    return k;
}
static void le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static size_t push_segment(uint8_t *out, uint32_t sn, uint32_t len) {
    memset(out, 0, 24 + len);
    le32(out, RX_CONV); out[4] = 81; out[6] = 128;
    le32(out + 12, sn); le32(out + 20, len);
    memset(out + 24, 0x5A, len);
    return 24 + len;
}

static void session_limit_and_ikcp_cases(void) {
    uint8_t k_c2s[32], k_s2c[32]; memset(k_c2s, 0xA1, 32); memset(k_s2c, 0xB2, 32);
    uint8_t seg[2048];

    /* ── the session has its rcv_wnd as configured (§11) ── */
    {
        sn_client_session s; sn_kcp_tuning t = SN_KCP_TUNING_DEFAULT;
        CHECK(sn_client_session_init(&s, 0x1234u, k_c2s, k_s2c) == SN_CS_OK, "rcv_wnd: init");
        CHECK(s.kcp->rcv_wnd == (IUINT32)t.rcv_wnd, "rcv_wnd is the configured ceiling, not clamped up to 128");
        sn_client_session_free(&s);
    }

    /* ── a datagram of 43 octets is below the floor (24 KCP + 20 envelope) and is not even opened ── */
    {
        sn_client_session s;
        sn_client_session_init(&s, 0x1234u, k_c2s, k_s2c);
        uint8_t plain[SN_KCP_OVERHEAD]; memset(plain, 0x77, sizeof plain);
        uint8_t dg[256]; size_t n = 0;
        CHECK(sn_seal(k_s2c, 0, 1, plain, sizeof plain - 1, dg, &n) == 0 && n == SN_KCP_OVERHEAD + SN_ENVELOPE_LEN - 1,
              "short datagram: validly sealed, one octet below the floor");
        CHECK(sn_client_session_input(&s, dg, n, 100) == 0 && s.accepted == 0,
              "a datagram below the §7.5 floor is dropped and does not count as accepted");
        CHECK(sn_seal(k_s2c, 0, 1, plain, sizeof plain, dg, &n) == 0 &&
              sn_client_session_input(&s, dg, n, 100) == 0 && s.accepted == 1,
              "one at the floor is accepted (control)");
        sn_client_session_free(&s);
    }

    /* ── sealing past the end of the c2s sequence space is recorded (§3.6) ── */
    {
        sn_client_session s;
        sn_client_session_init(&s, 0x1234u, k_c2s, k_s2c);
        sn_client_session_set_send(&s, no_send, NULL);
        atomic_store(&s.c2s_seq.next, (uint64_t)0);
        CHECK(sn_client_session_send(&s, (const uint8_t *)"x", 1, 100) == SN_CS_OK, "c2s sequence space: a send is accepted");
        CHECK(s.seq_exhausted == 1, "and the exhausted c2s sequence space is recorded");
        sn_client_session_free(&s);
    }

    /* ── a segment that cannot be stored is not acknowledged (ikcp.h change 2) ── */
    {
        ikcpcb *k = bare_receiver();
        size_t n = push_segment(seg, 0, 10);
        ikcp_allocator(budget_malloc, free);
        g_alloc_budget = -1;
        ikcp_input(k, (const char *)seg, (long)n); /* stored, acknowledged; the ack list now has room */
        CHECK(k->ackcount == 1 && k->rcv_nxt == 1, "unstored segment: sn 0 is stored and acknowledged");
        n = push_segment(seg, 1, 10);
        g_alloc_budget = 0; /* no allocation succeeds */
        ikcp_input(k, (const char *)seg, (long)n);
        g_alloc_budget = -1;
        ikcp_allocator(NULL, NULL);
        CHECK(k->ackcount == 1 && k->rcv_nxt == 1,
              "a segment that could not be stored is not acknowledged (the peer will retransmit it)");
        ikcp_release(k);
    }

    /* ── an ack list that cannot grow refuses the segment, it does not abort (ikcp.h change 1) ── */
    {
        ikcpcb *k = bare_receiver();
        size_t n = push_segment(seg, 0, 10);
        g_abort_msg = "\nFAIL ikcp aborted when its ack list could not grow\n";
        void (*prev)(int) = signal(SIGABRT, on_abort);
        ikcp_allocator(budget_malloc, free);
        g_alloc_budget = 1; /* the segment, then nothing */
        ikcp_input(k, (const char *)seg, (long)n);
        g_alloc_budget = -1;
        ikcp_allocator(NULL, NULL);
        signal(SIGABRT, prev);
        CHECK(k->ackcount == 0 && k->nrcv_que == 0 && k->rcv_nxt == 0,
              "a failed ack-list allocation leaves the segment unstored and unacknowledged");
        ikcp_release(k);
    }

    /* ── a fresh KCP object has no out-of-order budget (ikcp.h change 3: off unless set) ── */
    {
        ikcpcb *k = bare_receiver();
        CHECK(k->rcv_ooo_budget == 0, "a fresh KCP object has no out-of-order budget");
        for (uint32_t sn = 1; sn <= 5; sn++) {
            size_t n = push_segment(seg, sn, 1000);
            ikcp_input(k, (const char *)seg, (long)n);
        }
        CHECK(k->nrcv_buf == 5 && k->ackcount == 5, "five out-of-order segments are all stored and acknowledged");
        ikcp_release(k);
    }
}

int main(void) {
    if (sodium_init() < 0) { printf("sodium\n"); return 1; }

    /* ── admission, so the two ends share §4.5 keys ── */
    sn_device dev; sn_prefix local[1];
    memset(PSK, 0x11, 32);
    uint8_t cookie_secret[32]; memset(cookie_secret, 0x22, 32);
    uint8_t ae[8] = {0,1,2,3,4,5,6,7};
    v4mapped(local[0].a16, 192,168,4,1); local[0].is_v4=1; local[0].bits=24;
    uint8_t kd[32]; sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(&dev, kd, DEVICE_ID, cookie_secret, ae, local, 1, 8000);
    dev.rand_fill = fixed_rand;
    sn_device_locks_init(&dev);
    sn_device_set_send(&dev, device_sends, NULL);

    uint8_t nonce[24]; memset(nonce, 0xAB, 24);
    uint8_t src[16];   v4mapped(src, 192,168,4,2);
    uint8_t init[SN_INIT_LEN]; ch_init(PSK, DEVICE_ID, nonce, init);
    uint8_t retry[SN_RETRY_LEN];
    CHECK(sn_handle_init(&dev, init, SN_INIT_LEN, src, PORT, 8000, retry) == SN_RETRY_LEN, "RETRY");
    uint8_t ec_priv[32]; memset(ec_priv, 0x07, 32);
    uint8_t fin[SN_FINISH_LEN]; ch_finish(PSK, DEVICE_ID, nonce, retry, ec_priv, fin, NULL);
    uint8_t admit[SN_ADMIT_LEN];
    CHECK(sn_handle_finish(&dev, fin, SN_FINISH_LEN, src, PORT, 8000, admit) == SN_ADMIT_LEN, "ADMIT");

    uint8_t kc2s[32], ks2c[32], kkc2s[32], kks2c[32];
    ch_session_from(PSK, DEVICE_ID, nonce, retry, ec_priv, admit, kc2s, ks2c, kkc2s, kks2c);

    /* ── the session under test ── */
    sn_client_session cs;
    CHECK(sn_client_session_init(&cs, 0x11223344u, kkc2s, kks2c) == SN_CS_OK, "session init");
    sn_client_session_set_send(&cs, client_sends, NULL);
    sn_client_session_set_on_msg(&cs, on_msg, NULL);

    /* ── the promoting PUSH (§8.5): first client datagram promotes the pending ── */
    uint32_t now = 8100;
    const char *first = "hello-device";
    CHECK(sn_client_session_send(&cs, (const uint8_t *)first, strlen(first), now) == SN_CS_OK,
          "client send accepted");
    CHECK(g_to_device_len > 0, "client emitted a sealed datagram");
    CHECK(sn_handle_envelope(&dev, g_to_device, g_to_device_len, src, PORT, now) == SN_ENV_PROMOTED,
          "device accepted the promoting PUSH");
    CHECK(dev.primary.active, "device has a primary");
    {
        uint8_t got[256];
        int n = sn_primary_recv(&dev, got, (int)sizeof got);
        CHECK(n == (int)strlen(first) && memcmp(got, first, strlen(first)) == 0,
              "device received the client's bytes");
    }

    /* ── device → client ── */
    const char *reply = "hello-client";
    g_to_client_len = 0; g_got_count = 0;
    CHECK(sn_primary_send(&dev, (const uint8_t *)reply, (int)strlen(reply), now) >= 0,
          "device send accepted");
    /* KCP flushes on its interval, not on send, so step past one. */
    for (uint32_t t = now; t <= now + 200 && g_to_client_len == 0; t += 20) {
        sn_primary_update(&dev, t);
    }
    CHECK(g_to_client_len > 0, "device emitted a sealed datagram");
    CHECK(sn_client_session_input(&cs, g_to_client, g_to_client_len, now + 200) == 1,
          "client delivered one message");
    CHECK(g_got_len == strlen(reply) && memcmp(g_got, reply, g_got_len) == 0,
          "client received the device's bytes");

    /* ── §8.2: the same datagram twice is a replay ── */
    g_got_count = 0;
    CHECK(sn_client_session_input(&cs, g_to_client, g_to_client_len, now + 20) == 0 &&
          g_got_count == 0, "replayed datagram dropped");

    /* ── §8.1: a forged datagram is indistinguishable from noise ── */
    {
        uint8_t bad[2048]; memcpy(bad, g_to_client, g_to_client_len);
        bad[0] ^= 1;
        g_got_count = 0;
        CHECK(sn_client_session_input(&cs, bad, g_to_client_len, now + 30) == 0 &&
              g_got_count == 0, "tampered datagram dropped");
    }

    /* ── a len no message can have is refused before any arithmetic ──
     *
     * It used to be cast to int for the segment count, multiplied by mss in
     * int (signed overflow, UB), and truncated to int for ikcp_send, so 2^32+4
     * went out as 4 bytes and reported success. Refused before anything reads
     * the buffer, so the small one here is enough. */
    {
        uint8_t small[8] = {0};
        int waitsnd = ikcp_waitsnd(cs.kcp);
#if SIZE_MAX > UINT32_MAX
        size_t huge = (size_t)0x100000004ULL;   /* > INT_MAX, and 4 when cast */
#else
        size_t huge = (size_t)INT_MAX + 5;      /* > INT_MAX, and negative when cast */
#endif
        CHECK(sn_client_session_send(&cs, small, huge, now + 35) == SN_CS_ERR,
              "a len above INT_MAX is refused, not truncated");
        CHECK(sn_client_session_send(&cs, small, (size_t)-1, now + 35) == SN_CS_ERR,
              "SIZE_MAX is refused");
        static uint8_t over[SN_CS_MSG_MAX + 1];
        CHECK(sn_client_session_send(&cs, over, sizeof over, now + 35) == SN_CS_ERR,
              "a message larger than the whole §9.5 cap is an error, not QUEUE_FULL");
        CHECK(ikcp_waitsnd(cs.kcp) == waitsnd && !cs.broken,
              "and nothing was queued: the session is intact");
    }

    /* ── message layer 7.3: a message that can never fit is an error at once ── */
    {
        sn_client_session cs3;
        CHECK(sn_client_session_init(&cs3, 0x99aabbccu, kkc2s, kks2c) == SN_CS_OK,
              "third session init");
        sn_client_session_set_send(&cs3, client_sends, NULL);
        size_t mss = cs3.kcp->mss;
        size_t cap = (SN_SEND_QUEUE_MAX / mss) * mss;
        static uint8_t big[SN_SEND_QUEUE_MAX]; memset(big, 'z', sizeof big);
        printf("     (mss %zu, whole-segment cap %zu)\n", mss, cap);
        CHECK(cap + 1 <= SN_CS_MSG_MAX && ikcp_waitsnd(cs3.kcp) == 0 &&
              sn_client_session_send(&cs3, big, cap + 1, now + 70) == SN_CS_ERR &&
              ikcp_waitsnd(cs3.kcp) == 0 && !cs3.broken,
              "message layer 7.3: a message one byte over the whole-segment cap is SN_CS_ERR");
        CHECK(sn_client_session_send(&cs3, big, cap, now + 70) == SN_CS_OK,
              "message layer 7.3: a message of exactly the cap is accepted");
        sn_client_session_free(&cs3);
    }

    /* ── §9.5: the send cap refuses rather than growing without a peer ── */
    {
        uint8_t blob[1024]; memset(blob, 'x', sizeof blob);
        int rc = SN_CS_OK, sent = 0;
        /* Nothing drains the far side now, so the queue only grows. */
        for (int i = 0; i < 4096 && rc == SN_CS_OK; i++) {
            rc = sn_client_session_send(&cs, blob, sizeof blob, now + 40);
            if (rc == SN_CS_OK) sent++;
        }
        CHECK(rc == SN_CS_QUEUE_FULL, "send refused at the §9.5 cap, not queued forever");
        CHECK(sent > 0, "the cap is not so low that nothing sends");
        printf("     (cap reached after %d writes of %zu bytes)\n", sent, sizeof blob);
    }

    /* ── ikcp_send failing mid-message is fatal, never a retry ──
     *
     * A fresh session so the queue is empty: one 3-segment message, with the
     * allocator allowing exactly one segment. ikcp_send returns -2 having
     * queued the first; a retry would then put those bytes in the stream
     * twice, so the session must refuse everything after. */
    {
        sn_client_session cs2;
        CHECK(sn_client_session_init(&cs2, 0x55667788u, kkc2s, kks2c) == SN_CS_OK,
              "second session init");
        int sent_dgrams = 0;
        g_to_device_len = 0;
        sn_client_session_set_send(&cs2, client_sends, NULL);
        static uint8_t three[3000]; memset(three, 'y', sizeof three);
        g_alloc_budget = 1;
        ikcp_allocator(budget_malloc, free);
        int rc = sn_client_session_send(&cs2, three, sizeof three, now + 50);
        ikcp_allocator(NULL, NULL);
        g_alloc_budget = -1;
        CHECK(rc == SN_CS_ERR, "an OOM mid-fragmentation is an error, not QUEUE_FULL");
        CHECK(cs2.broken, "and the session is marked broken");
        CHECK(sn_client_session_send(&cs2, three, sizeof three, now + 60) == SN_CS_ERR,
              "a retry is refused rather than duplicating the queued part");
        for (uint32_t t = now + 60; t <= now + 400; t += 20) {
            sn_client_session_update(&cs2, t);
            if (g_to_device_len) { sent_dgrams++; g_to_device_len = 0; }
        }
        CHECK(sent_dgrams == 0, "the partial message never reaches the wire");
        sn_client_session_free(&cs2);
    }

    /* ── each allocation of a session, failed in turn ──
     * ikcp_create makes two and ikcp_setmtu one: whichever fails, so does init,
     * and the keys are wiped. */
    for (int budget = 0; budget < 3; budget++) {
        char m[64];
        sn_client_session cf;
        static const uint8_t zero[32];
        g_alloc_budget = budget;
        ikcp_allocator(budget_malloc, free);
        int rc = sn_client_session_init(&cf, 0x31415926u, kkc2s, kks2c);
        ikcp_allocator(NULL, NULL);
        g_alloc_budget = -1;
        snprintf(m, sizeof m, "init fails when allocation %d fails", budget + 1);
        CHECK(rc == SN_CS_ERR && cf.kcp == NULL, m);
        snprintf(m, sizeof m, "and the keys are wiped (allocation %d)", budget + 1);
        CHECK(memcmp(cf.k_kcp_c2s, zero, 32) == 0 && memcmp(cf.k_kcp_s2c, zero, 32) == 0, m);
        sn_client_session_free(&cf);
    }

    /* ── the output callback seals a full datagram and refuses a larger one ── */
    for (int over = 0; over < 2; over++) {
        sn_client_session cb;
        int mtu = SN_WIRE_MTU - SN_ENVELOPE_LEN + over;
        CHECK(sn_client_session_init(&cb, 0x27182818u, kkc2s, kks2c) == SN_CS_OK &&
              cb.kcp->mtu == SN_WIRE_MTU - SN_ENVELOPE_LEN, "output bound: session init");
        sn_client_session_set_send(&cb, client_sends, NULL);
        ikcp_setmtu(cb.kcp, mtu);
        static uint8_t seg[2 * SN_WIRE_MTU];
        size_t longest = 0;
        g_to_device_len = 0;
        CHECK(sn_client_session_send(&cb, seg, 2 * (size_t)cb.kcp->mss, now + 80) == SN_CS_OK,
              "output bound: queued");
        for (uint32_t t = now + 80; t <= now + 400; t += 20) {
            sn_client_session_update(&cb, t);
            if (g_to_device_len > longest) longest = g_to_device_len;
        }
        if (over) CHECK(longest <= SN_WIRE_MTU, "output bound: a longer datagram is not sent");
        else      CHECK(longest == SN_WIRE_MTU, "output bound: a full datagram is sent");
        sn_client_session_free(&cb);
    }

    /* ── the opened datagram does not stay on the stack, whatever became of it ── */
    {
        struct { const char *what; int len, bad_conv, again, flip, want; } c[] = {
            { "no message",     0, 0, 0, 0, 0 }, { "a message",      5, 0, 0, 0, 1 },
            { "another conv",   5, 1, 0, 0, 0 }, { "a replay",       5, 0, 1, 0, 0 },
            { "a wrong tag",    5, 0, 0, 1, 0 }, { "a closing call", 5, 0, 0, 0, 1 },
        };
        for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
            char m[96];
            sn_client_session cw;
            uint8_t seg[24 + 5], dg[64];
            size_t dglen = 0;
            CHECK(sn_client_session_init(&cw, 1u, kkc2s, kks2c) == SN_CS_OK, "wipe: session init");
            sn_client_session_set_on_msg(&cw, i == 5 ? on_msg_free : on_msg, &cw);
            memset(seg, 0, sizeof seg);
            seg[0] = c[i].bad_conv ? 2 : 1;
            seg[4] = c[i].len ? 81 : 84; /* PUSH, or WINS */
            seg[20] = (uint8_t)c[i].len;
            memset(seg + 24, 'p', 5);
            sn_seal(kks2c, 0, 1, seg, 24 + (size_t)c[i].len, dg, &dglen);
            if (c[i].flip) dg[dglen - 1] ^= 1;
            if (c[i].again) sn_client_session_input(&cw, dg, dglen, now);
            g_plain = NULL; g_plain_wiped = 0;
            snprintf(m, sizeof m, "wipe: %s gives %d", c[i].what, c[i].want);
            CHECK(sn_client_session_input(&cw, dg, dglen, now) == c[i].want, m);
            snprintf(m, sizeof m, "wipe: the buffer is wiped after %s", c[i].what);
            CHECK(g_plain != NULL && g_plain_wiped, m);
            sn_client_session_free(&cw);
        }
    }

    sn_client_session_free(&cs);
    CHECK(cs.kcp == NULL, "free is idempotent-safe");
    sn_client_session_free(&cs);

    sn_device_release_primary(&dev);

    sn_device_locks_free(&dev);
    session_limit_and_ikcp_cases();
    if (failures) { printf("%d FAILURES\n", failures); return 1; }
    printf("all client-session cases pass\n");
    return 0;
}
