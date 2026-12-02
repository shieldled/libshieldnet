/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* A KCP PUSH without data adds nothing to the stream: what is queued behind it
 * is read at once, by the device and by the client (#36). No sender of this
 * repository emits one, so the segments are built by hand. */
#include "client_e2e_harness.h"

#include <pthread.h>

/* ── a datagram of hand-built PUSH segments ── */
static uint8_t g_pt[SN_WIRE_MTU]; static size_t g_pt_len;
static void le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
/* The next segment of k's stream; without data if n is 0. */
static void push(ikcpcb *k, const void *data, size_t n) {
    uint8_t *s = g_pt + g_pt_len;
    memset(s, 0, 24);
    le32(s, k->conv); s[4] = 81; s[6] = 128;
    le32(s + 8, k->current); le32(s + 12, k->snd_nxt++); le32(s + 16, k->rcv_nxt);
    le32(s + 20, (uint32_t)n);
    if (n > 0) memcpy(s + 24, data, n);
    g_pt_len += 24 + n;
}
static void empty(ikcpcb *k, int n) { while (n-- > 0) push(k, NULL, 0); }

static uint8_t g_env[2048]; static size_t g_env_len;
static void seal(const uint8_t key[32], int c2s, sn_sender *seq) {
    uint64_t s;
    sn_sender_alloc(seq, &s);
    sn_seal(key, c2s, s, g_pt, g_pt_len, g_env, &g_env_len);
    g_pt_len = 0;
}
static sn_env_result to_device(void) {
    uint8_t src[16]; v4m(src, 2);
    return sn_handle_envelope(&dev, g_env, g_env_len, src, PORT, h_t);
}
/* How far the device's receive sequence is. Each call that hands over a datagram
 * is told by how many segments it must move: what never arrived is no evidence. */
static uint32_t dev_nxt(void) { return dev.primary.active ? dev.primary.kcp->rcv_nxt : 0; }
static sn_env_result give_device(uint32_t segs) {
    uint32_t nxt = dev_nxt();
    seal(h_c.sess.k_kcp_c2s, 1, &h_c.sess.c2s_seq);
    sn_env_result res = to_device();
    CHECK(dev_nxt() - nxt == segs, "the device has each segment");
    return res;
}
static void give_client(uint32_t segs) {
    uint32_t nxt = h_c.sess.kcp->rcv_nxt;
    seal(dev.primary.k_kcp_s2c, 0, &dev.primary.s2c_seq);
    sn_client_input(&h_c, g_env, g_env_len, h_t);
    CHECK(h_c.sess.kcp && h_c.sess.kcp->rcv_nxt - nxt == segs, "the client has each segment");
}

/* One message as it is on the stream, header included. */
static uint8_t g_msg[256];
static size_t message(sn_app_tx *tx, uint8_t kind, size_t body_len) {
    static const uint8_t body[128];
    uint32_t type = 0, original = 0; uint64_t num = 0; size_t len = 0;
    if (sn_app_seal(tx, kind, body, body_len, &type, &num, &original, &len) != 0) return 0;
    protocol_marshal_aad((uint32_t)len, original, type, num, g_msg);
    memcpy(g_msg + PROTOCOL_HEADER_SIZE, tx->enc, len);
    return PROTOCOL_HEADER_SIZE + len;
}
static size_t ping(void) { return message(&h_c.app_tx, 0x07, 0); }

/* ── a step that already waits when the datagram arrives ── */
#define LATE_MS 200
static void *later(void *arg) {
    (void)arg;
    shieldnet_os_sleep_ms(LATE_MS);
    to_device();
    return NULL;
}
static uint32_t g_took;
static int step_and_later(uint32_t segs, int timeout_ms) {
    uint32_t nxt = dev_nxt();
    seal(h_c.sess.k_kcp_c2s, 1, &h_c.sess.c2s_seq);
    shieldnet_signal_wait(dev.data_ready, 0); /* left over: the step must wait for the datagram's */
    pthread_t th;
    if (pthread_create(&th, NULL, later, NULL) != 0) return -99;
    uint32_t t0 = shieldnet_os_now_ms();
    int rc = sn_agent_step(&ag, h_t, timeout_ms);
    g_took = shieldnet_os_now_ms() - t0;
    pthread_join(th, NULL);
    printf("     (step returned %d after %u ms)\n", rc, (unsigned)g_took);
    return dev_nxt() - nxt == segs ? rc : -98;
}
static int device_up(void) {
    int up = h_open(sizeof s_carry, sizeof s_raw, sizeof s_enc) && h_up();
    CHECK(up, "session up");
    return up;
}

static void device_cases(int argc, char **argv) {
    ikcpcb *k;
    size_t n;

    if (h_wants(argc, argv, 1) && device_up()) {
        k = h_c.sess.kcp;
        n = ping(); empty(k, 1); push(k, g_msg, n);
        CHECK(step_and_later(2, 2000) == 1 && g_took < 1500,
              "#36 1: a message behind an empty segment ends the wait");
    }
    if (h_wants(argc, argv, 1) && device_up()) {
        k = h_c.sess.kcp;
        n = ping(); empty(k, 3); push(k, g_msg, n); empty(k, 2);
        CHECK(step_and_later(6, 2000) == 1 && g_took < 1500,
              "#36 1: so does one behind several");
        CHECK(sn_agent_step(&ag, h_t, 0) == 0 && dev.primary.kcp->nrcv_que == 0,
              "#36 1: and those after it are no message");
    }

    if (h_wants(argc, argv, 2) && device_up()) {
        k = h_c.sess.kcp;
        n = ping();
        push(k, g_msg, PROTOCOL_HEADER_SIZE);
        give_device(1);
        empty(k, 1); push(k, g_msg + PROTOCOL_HEADER_SIZE, n - PROTOCOL_HEADER_SIZE);
        CHECK(step_and_later(2, 15000) == 1 && sn_device_session_active(&dev, ag.io_st.gen),
              "#36 2: a body behind an empty segment completes its frame");
    }

    /* What held before and must go on holding. */
    if (h_wants(argc, argv, 5) && device_up()) {
        k = h_c.sess.kcp;
        empty(k, 3);
        CHECK(step_and_later(3, 400) == 0 && g_took >= 390 && g_took < 1500,
              "#36 guard: empty segments only are no message, and the step keeps its timeout");
        CHECK(sn_agent_step(&ag, h_t, 0) == 0 && dev.primary.kcp->nrcv_que == 0,
              "#36: and they leave the receive window");
        n = ping(); push(k, g_msg, n); empty(k, 1);
        give_device(2);
        CHECK(sn_agent_step(&ag, h_t, 500) == 1 && sn_agent_step(&ag, h_t, 0) == 0,
              "#36 guard: an empty segment behind a message");
        n = ping(); empty(k, 1); push(k, g_msg, n);
        give_device(2);
        CHECK(sn_agent_step(&ag, h_t, 500) == 1,
              "#36 guard: a message behind an empty segment, there before the step");
        n = ping(); push(k, g_msg, n);
        give_device(1);
        CHECK(sn_agent_step(&ag, h_t, 500) == 1 && h_up(), "#36 guard: the stream is still aligned");
    }

    if (h_wants(argc, argv, 6)) {
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_take_control_app_padded(&h_c, 0x07, NULL, 0, h_t);
        for (int i = 0; i < 40 && sn_client_get_state(&h_c) != SN_CLIENT_AWAIT_PUSH_ACK; i++) h_round();
        CHECK(sn_client_get_state(&h_c) == SN_CLIENT_AWAIT_PUSH_ACK && q_dev_n == 1,
              "the promoting PUSH is out");
        /* The same message, behind an empty segment. */
        k = h_c.sess.kcp;
        struct IKCPSEG *first = iqueue_entry(k->snd_buf.next, struct IKCPSEG, node);
        q_dev_n = 0;
        k->snd_nxt = first->sn;
        empty(k, 1); push(k, first->data, first->len);
        CHECK(give_device(2) == SN_ENV_PROMOTED, "#36 guard: an empty segment promotes");
        sn_agent_init(&ag, &dev, &h_ops, hd_raw, sizeof hd_raw, hd_dec, sizeof hd_dec,
                      hd_dcmp, sizeof hd_dcmp, hd_enc, sizeof hd_enc);
        g_bound = 1;
        CHECK(sn_agent_step(&ag, h_t, 500) == 1, "#36 guard: and the message behind it is read");
        int before = app_count;
        h_run(10);
        CHECK(h_up() && app_count == before + 1, "#36 guard: and answered");
    }

    if (h_wants(argc, argv, 7) && device_up()) {
        static const uint8_t body[3000];
        static const size_t sizes[] = { 0, 64, 65, 129, 257, 512, 513, 3000 };
        for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
            char m[96];
            int before = app_count;
            snprintf(m, sizeof m, "#36 guard: a message of %zu octets is answered once", sizes[i]);
            int sent = sn_client_send_app_padded(&h_c, 0x20, body, sizes[i], h_t) == SN_CS_OK;
            h_run(20);
            CHECK(sent && app_count == before + 1 && h_up(), m);
        }
    }

    /* sn_primary_recv itself. */
    if (h_wants(argc, argv, 8) && device_up()) {
        uint8_t data[200], got[2 * sizeof data + 7], piece[7];
        uint32_t gen = ag.io_st.gen;
        k = h_c.sess.kcp;
        for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)i;

        empty(k, 1); push(k, data, sizeof data);
        give_device(2);
        CHECK(sn_primary_recv(&dev, piece, 0) == 0 && sn_primary_recv_gen(&dev, gen - 1, piece, 7) < 0 &&
              dev.primary.kcp->nrcv_que == 2,
              "#36 guard: no room, or another session's reader: an empty segment stays");
        CHECK(sn_primary_recv_gen(&dev, gen, piece, 7) == 7 && memcmp(piece, data, 7) == 0,
              "#36: an empty segment before one longer than the buffer");
        int rest = sn_primary_recv(&dev, got, sizeof got);
        CHECK(rest == (int)sizeof data - 7 && memcmp(got, data + 7, (size_t)rest) == 0,
              "#36: and what is left of that one");

        push(k, data, 20); empty(k, 2); push(k, data + 20, 80); empty(k, 1);
        give_device(5);
        size_t total = 0;
        for (int r; (r = sn_primary_recv(&dev, piece, sizeof piece)) > 0; total += (size_t)r)
            memcpy(got + total, piece, (size_t)r);
        CHECK(total == 100 && memcmp(got, data, 100) == 0 && dev.primary.kcp->nrcv_que == 0,
              "#36: empty segments between two read in pieces");

        /* More than the receive window holds: each segment read admits one that
         * waits behind it, so one read passes them all. */
        uint32_t wnd = dev.primary.kcp->rcv_wnd;
        empty(k, (int)(2 * wnd - 1)); push(k, data, 50);
        give_device(wnd);
        CHECK(dev.primary.kcp->nrcv_que == wnd && dev.primary.kcp->nrcv_buf == wnd,
              "a window of segments is queued and a window waits");
        CHECK(sn_primary_recv(&dev, got, sizeof got) == 50 && memcmp(got, data, 50) == 0,
              "#36: a window of empty segments and more, before data");
        CHECK(dev.primary.kcp->nrcv_que == 0 && dev.primary.kcp->nrcv_buf == 0 &&
              sn_primary_recv(&dev, got, sizeof got) == 0, "#36: and nothing is left");
    }
}

/* ── sn_client_session_input ── */
static int c_msgs, c_no_data; static uint8_t c_got[64]; static size_t c_got_len;
static sn_client_session *c_free_me;
static void on_segment(void *ctx, const uint8_t *msg, size_t len) {
    (void)ctx;
    c_msgs++;
    c_no_data += len == 0;
    if (len <= sizeof c_got - c_got_len) { memcpy(c_got + c_got_len, msg, len); c_got_len += len; }
    if (c_free_me) sn_client_session_free(c_free_me);
}

/* What `spec` describes ('.': an empty segment, another character: a segment of
 * that octet) as one datagram into a session of its own. */
static int session_input(sn_client_session *s, const char *spec, int free_in_callback) {
    static const uint8_t kc[32] = {1}, ks[32] = {2};
    static ikcpcb peer;
    sn_sender seq;
    if (!h_made) h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc); /* h_done frees one */
    memset(&peer, 0, sizeof peer);
    peer.conv = 0x36u;
    sn_sender_init(&seq);
    c_msgs = c_no_data = 0; c_got_len = 0;
    sn_client_session_init(s, peer.conv, kc, ks);
    sn_client_session_set_on_msg(s, on_segment, NULL);
    c_free_me = free_in_callback ? s : NULL;
    for (const char *c = spec; *c; c++) push(&peer, c, *c != '.');
    seal(ks, 0, &seq);
    int n = sn_client_session_input(s, g_env, g_env_len, 100);
    return s->kcp && s->kcp->rcv_nxt != strlen(spec) ? -98 : n; /* as above */
}
static int got_is(const char *want, int msgs) {
    return c_msgs == msgs && c_no_data == 0 && c_got_len == strlen(want) && memcmp(c_got, want, c_got_len) == 0;
}

static void client_cases(int argc, char **argv) {
    if (h_wants(argc, argv, 3)) {
        sn_client_session s;
        CHECK(session_input(&s, ".a", 0) == 1 && got_is("a", 1),
              "#36 3: an answer behind an empty segment is delivered");
        sn_client_session_free(&s);
        CHECK(session_input(&s, "..a.b...c..", 0) == 3 && got_is("abc", 3) && s.kcp->nrcv_que == 0,
              "#36 3: so are three among several, and only they are counted");
        sn_client_session_free(&s);
        /* The default receive window is 8: 8 queued and 8 waiting behind them. */
        CHECK(session_input(&s, "...............a", 0) == 1 && got_is("a", 1) &&
              s.kcp->nrcv_que == 0 && s.kcp->nrcv_buf == 0,
              "#36 3: and one behind a window of them and more");
        sn_client_session_free(&s);
    }

    if (h_wants(argc, argv, 4) && device_up()) {
        ikcpcb *k = dev.primary.kcp;
        int before = app_count;
        sn_primary_next_s2c_msgnum(&dev, ag.io_st.gen, &ag.tx.next_msgnum);
        size_t n = message(&ag.tx, 0x84, 40);
        push(k, g_msg, PROTOCOL_HEADER_SIZE);
        give_client(1);
        CHECK(app_count == before && h_c.carry_len == PROTOCOL_HEADER_SIZE, "the client holds a header");
        empty(k, 1); push(k, g_msg + PROTOCOL_HEADER_SIZE, n - PROTOCOL_HEADER_SIZE);
        give_client(2);
        CHECK(app_count == before + 1 && last_kind == 0x84 && last_len == 40,
              "#36 4: a body behind an empty segment is delivered");
        for (uint32_t t = 0; t < SN_MID_FRAME_BUDGET_MS + 2000; t += 20) sn_client_tick(&h_c, h_t += 20);
        printf("     (state %d, end reason %d)\n", (int)sn_client_get_state(&h_c),
               (int)sn_client_get_end_reason(&h_c));
        CHECK(sn_client_get_state(&h_c) == SN_CLIENT_ESTABLISHED,
              "#36 4: and the session outlives the mid-frame budget");
    }

    /* What held before and must go on holding. */
    if (h_wants(argc, argv, 9)) {
        sn_client_session s;
        CHECK(session_input(&s, "...", 0) == 0 && got_is("", 0) && s.accepted == 1,
              "#36 guard: empty segments only deliver nothing");
        CHECK(s.kcp->nrcv_que == 0, "#36: and they leave the receive window");
        sn_client_session_free(&s);
        CHECK(session_input(&s, "a.", 0) == 1 && got_is("a", 1), "#36 guard: an empty segment behind an answer");
        sn_client_session_free(&s);
        CHECK(session_input(&s, "abc", 0) == 3 && got_is("abc", 3), "#36 guard: no empty segment");
        sn_client_session_free(&s);
        CHECK(session_input(&s, "a.b", 1) == 1 && got_is("a", 1) && s.kcp == NULL,
              "#36 guard: a callback that ends the session ends the drain");
    }
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    device_cases(argc, argv);
    client_cases(argc, argv);
    return h_done();
}
