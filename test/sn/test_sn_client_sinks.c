/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* sn_client_set_send and sn_client_set_on_msg on a client in a session. */
#include "client_e2e_harness.h"

static int other_sent;
static void other_sink(void *ctx, const uint8_t *d, size_t l) {
    if (ctx == &other_sent) other_sent++;
    to_dev(NULL, d, l);
}

static int msg_old, msg_new;
static size_t msg_len;
static void on_msg_count(void *ctx, const uint8_t *m, size_t l) { (void)m; (*(int *)ctx)++; msg_len = l; }

/* A raw client's session: the device has no agent, only a stream. */
static int open_raw(void) {
    h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
    sn_client_set_app_buffers(&h_c, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
    sn_client_set_on_msg(&h_c, on_msg_count, &msg_old);
    g_bound = 2;
    sn_client_take_control(&h_c, (const uint8_t *)"hello", 5, h_t);
    h_run(40);
    return sn_client_get_state(&h_c) == SN_CLIENT_ESTABLISHED && dev.primary.active;
}
static void dev_says(const char *s) {
    sn_primary_send(&dev, (const uint8_t *)s, (int)strlen(s), h_t);
    h_run(10);
}

/* End the session and put a new device in the old one's place. */
static void new_device(void) {
    sn_client_close(&h_c);
    sn_device_release_primary(&dev);
    sn_device_locks_free(&dev);
    make_device();
    q_dev_n = q_cli_n = 0;
}

/* Admit until the promoting PUSH is out and not acknowledged yet. */
static int await_push_ack(void) {
    for (int i = 0; i < 40 && sn_client_get_state(&h_c) != SN_CLIENT_AWAIT_PUSH_ACK; i++) h_round();
    return sn_client_get_state(&h_c) == SN_CLIENT_AWAIT_PUSH_ACK;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;

    if (h_wants(argc, argv, 1)) {
        CHECK(h_open(sizeof s_carry, sizeof s_raw, sizeof s_enc), "#16 2: established");
        sn_client_set_send(&h_c, other_sink, &other_sent);
        int before = app_count;
        sn_client_send_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(20);
        CHECK(other_sent > 0 && app_count == before + 1 && h_up(),
              "#16 2: after sn_client_set_send the datagrams go to the new sink");
        /* And to it alone: an unset sink is a lossy path, not a crash. */
        sn_client_set_send(&h_c, NULL, NULL);
        other_sent = 0;
        sn_client_send_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(10);
        CHECK(other_sent == 0 && app_count == before + 1, "#16 2: no sink: nothing is sent");
        sn_client_set_send(&h_c, to_dev, NULL);
        h_run(60);
        CHECK(app_count == before + 2 && h_up(), "#16 2: set again: KCP's retransmission arrives");
    }
    if (h_wants(argc, argv, 2)) {
        CHECK(open_raw(), "#16 2: raw session established");
        msg_old = msg_new = 0;
        dev_says("one");
        CHECK(msg_old == 1 && msg_len == 3, "#16 2: the first callback hears the device");
        sn_client_set_on_msg(&h_c, on_msg_count, &msg_new);
        dev_says("four");
        CHECK(msg_old == 1 && msg_new == 1 && msg_len == 4,
              "#16 2: after sn_client_set_on_msg the new callback does");
    }
    if (h_wants(argc, argv, 3)) {
        CHECK(h_open(sizeof s_carry, sizeof s_raw, sizeof s_enc), "#16 2: established with the app layer");
        msg_new = 0;
        sn_client_set_on_msg(&h_c, on_msg_count, &msg_new);
        int before = app_count;
        sn_client_send_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(20);
        CHECK(app_count == before + 1 && msg_new == 0 && h_up(),
              "#16 2: the app layer keeps its own stream callback");
    }
    if (h_wants(argc, argv, 4)) {
        /* IDLE and admission: as before, the setters take effect from the next datagram. */
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_set_send(&h_c, NULL, NULL);
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        other_sent = 0;
        sn_client_set_send(&h_c, other_sink, &other_sent);
        h_run(120);
        CHECK(other_sent > 1 && h_up(), "#16 2: a sink set during admission is used by it");
        sn_client_set_send(NULL, to_dev, NULL);
        sn_client_set_on_msg(NULL, on_msg_count, NULL);
    }
    if (h_wants(argc, argv, 5)) {
        /* Set in a session: still set for the next take-control. */
        CHECK(h_open(sizeof s_carry, sizeof s_raw, sizeof s_enc), "#16 2: established");
        sn_client_set_send(&h_c, other_sink, &other_sent);
        new_device();
        other_sent = 0;
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        CHECK(other_sent == 1, "#16 2: a sink set in a session gets the next take-control's INIT");
        h_run(40);
        int sent = other_sent;
        sn_client_send_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(20);
        CHECK(h_up() && other_sent > sent, "#16 2: and the datagrams of its session");
        CHECK(open_raw(), "#16 2: raw session established");
        sn_client_set_on_msg(&h_c, on_msg_count, &msg_new);
        new_device();
        g_bound = 2;
        sn_client_take_control(&h_c, (const uint8_t *)"hello", 5, h_t);
        h_run(40);
        msg_old = msg_new = 0;
        dev_says("again");
        CHECK(msg_old == 0 && msg_new == 1 && msg_len == 5,
              "#16 2: a callback set in a session hears the next one's device");
    }
    if (h_wants(argc, argv, 6)) {
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        CHECK(await_push_ack(), "#16 2: AWAIT_PUSH_ACK");
        other_sent = 0;
        sn_client_set_send(&h_c, other_sink, &other_sent);
        h_run(20);
        CHECK(other_sent > 0 && h_up(), "#16 2: a sink set in AWAIT_PUSH_ACK is the session's");
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_set_app_buffers(&h_c, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        sn_client_set_on_msg(&h_c, on_msg_count, &msg_old);
        g_bound = 2;
        sn_client_take_control(&h_c, (const uint8_t *)"hello", 5, h_t);
        CHECK(await_push_ack(), "#16 2: AWAIT_PUSH_ACK, raw");
        sn_client_set_on_msg(&h_c, on_msg_count, &msg_new);
        h_run(20);
        msg_old = msg_new = 0;
        dev_says("hi");
        CHECK(msg_old == 0 && msg_new == 1 && msg_len == 2,
              "#16 2: a callback set in AWAIT_PUSH_ACK is the session's");
    }
    return h_done();
}
