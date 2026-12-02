/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* sn_client_set_peer_bound: message layer 6.2 item 1 and 7.3, sled 3.6. The
 * device's receive bound is 100 unless a case says otherwise. */
#include "client_e2e_harness.h"

static uint8_t body[4096];

typedef int (*send_fn)(sn_client *, uint8_t, const uint8_t *, size_t, uint32_t);

/* One send: accepted with this Size and answered, or (want_size 0) refused with
 * nothing queued and no MessageNum spent. Either way the session is up after. */
static int sends(send_fn fn, size_t len, uint32_t want_size) {
    int before = app_count, waiting = ikcp_waitsnd(h_c.sess.kcp);
    uint64_t num = sn_client_last_tx_num(&h_c);
    int rc = fn(&h_c, 0x07, body, len, h_t);
    uint32_t size = rc == SN_CS_OK ? h_staged_size() : 0;
    int untouched = rc == SN_CS_ERR && ikcp_waitsnd(h_c.sess.kcp) == waiting &&
                    sn_client_last_tx_num(&h_c) == num;
    h_run(20);
    int answered = app_count - before;
    printf("     body %zu: rc %d, Size %u, answered %d, up %d\n", len, rc, (unsigned)size,
           answered, h_up());
    return size == want_size && answered == (want_size != 0) && h_up() &&
           (want_size != 0 || untouched);
}

static int open_bound(size_t dev_bound) {
    h_dev_bound = dev_bound;
    return h_open(sizeof s_carry, sizeof s_raw, sizeof s_enc);
}

/* Loses a bare acknowledgement (a KCP header in an envelope, 44 octets), so that
 * a response is the first envelope the client accepts. */
static void to_cli_no_ack(void *ctx, const uint8_t *d, size_t l) {
    if (l > 44) to_cli(ctx, d, l);
}

/* on_app for the case that sets the bound from the callback. */
static int cb_rc = 99;
static sn_client_state cb_state;
static void on_app_sets(void *ctx, uint32_t type, const uint8_t *b, size_t len) {
    on_app(ctx, type, b, len);
    if (cb_rc == 99) {
        cb_state = sn_client_get_state(&h_c);
        cb_rc = sn_client_set_peer_bound(&h_c, 100);
    }
}

/* Take control with a first message of len octets and return the Size it was
 * sent with. */
static uint32_t first_size(size_t len, int *answered) {
    h_dev_bound = len + 16 > 80 ? len + 16 : 80;   /* the least that admits it unpadded */
    h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
    int before = app_count;
    uint32_t size = 0;
    if (sn_client_take_control_app_padded(&h_c, 0x07, body, len, h_t) != SN_CLIENT_IN_PROGRESS)
        return 0;
    for (int i = 0; i < 60; i++) {
        h_round();
        if (size == 0 && sn_client_get_state(&h_c) == SN_CLIENT_AWAIT_PUSH_ACK) size = h_staged_size();
    }
    *answered = app_count - before;
    printf("     first message %zu: Size %u, answered %d, up %d\n", len, (unsigned)size, *answered, h_up());
    return size;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    static uint8_t comp[SN_CLIENT_COMPRESS_BUF_MIN];
    memset(body, 0x5a, sizeof body);   /* compresses to a few octets */

    if (h_wants(argc, argv, 1)) {
        CHECK(open_bound(100), "#12 1: established");
        CHECK(sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_OK, "#12 1: the bound is taken");
        CHECK(sends(sn_client_send_app_padded, 70, 86),
              "#12 1: padded, 70 octets go out unpadded and are answered");
        CHECK(sends(sn_client_send_app_padded, 64, 80), "#12 1: 64 octets are still padded to 64");
        CHECK(sends(sn_client_send_app_padded, 84, 100), "#12 1: 84 octets, the most that fits, go out");
        /* A bound never takes class 64 away: every device reads it. */
        CHECK(sends(sn_client_send_app_padded, 1, 80), "#12 1: bound 100: 1 octet is padded to 64");
        CHECK(open_bound(80) && sn_client_set_peer_bound(&h_c, 80) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 1, 80), "#12 1: bound 80: 1 octet is padded to 64");
        /* The last one set counts, higher or lower than the one before. */
        CHECK(open_bound(sizeof hd_raw) && sn_client_set_peer_bound(&h_c, 80) == SN_CLIENT_OK &&
              sn_client_set_peer_bound(&h_c, 144) == SN_CLIENT_OK &&
              sn_client_max_app_body(&h_c) == 128 && sends(sn_client_send_app_padded, 70, 144),
              "#12 1: a bound raised in a session: padded to 128");
        CHECK(sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 70, 86), "#12 1: and lowered again: unpadded");
        /* The class boundary: 144 holds class 128, 143 does not. */
        CHECK(open_bound(144) && sn_client_set_peer_bound(&h_c, 144) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 70, 144), "#12 1: bound 144: padded to 128");
        CHECK(open_bound(143) && sn_client_set_peer_bound(&h_c, 143) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 70, 86), "#12 1: bound 143: not");
        /* A bound above what the client itself can send changes nothing. */
        CHECK(open_bound(sizeof hd_raw), "#12 1: established, device bound 8192");
        size_t own = sn_client_max_app_body(&h_c);
        CHECK(sn_client_set_peer_bound(&h_c, 16777216) == SN_CLIENT_OK &&
              sn_client_max_app_body(&h_c) == own && sends(sn_client_send_app_padded, 300, 528),
              "#12 1: bound 16777216: padded to 512");
    }
    if (h_wants(argc, argv, 2)) {
        CHECK(open_bound(100) && sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_OK, "#12 2: bound 100");
        CHECK(sends(sn_client_send_app_padded, 90, 0), "#12 2: padded, 90 octets are refused");
        CHECK(sends(sn_client_send_app, 90, 0), "#12 2: unpadded, 90 octets are refused");
        CHECK(sends(sn_client_send_app, 85, 0), "#12 2: 85 octets (Size 101) are refused");
        CHECK(sends(sn_client_send_app, 84, 100), "#12 2: 84 octets (Size 100) are sent");
        CHECK(sn_client_max_app_body(&h_c) == 84, "#12 2: sn_client_max_app_body is 84");
        CHECK(sends(sn_client_send_app_padded, sizeof body, 0), "#12 2: 4096 octets are refused");
    }
    if (h_wants(argc, argv, 3)) {
        h_dev_bound = 100;
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_set_compress_buffer(&h_c, comp, sizeof comp);
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(40);
        CHECK(h_up() && sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_OK, "#12 3: bound 100");
        CHECK(sends(sn_client_send_app_compressed, 85, 0),
              "#12 3: 85 octets that compress below the bound are refused");
        CHECK(sends(sn_client_send_app_compressed, 2000, 0), "#12 3: 2000 octets too");
        int before = app_count;
        CHECK(sn_client_send_app_compressed(&h_c, 0x07, body, 84, h_t) == SN_CS_OK &&
              h_staged_size() < 84, "#12 3: 84 octets are sent, compressed");
        h_run(20);
        CHECK(app_count == before + 1 && h_up(), "#12 3: and answered");
        /* Not compressible: the same limit, through the plain path. */
        for (size_t i = 0; i < 90; i++) body[i] = (uint8_t)(i * 7 + 3);
        CHECK(sends(sn_client_send_app_compressed, 85, 0), "#12 3: 85 incompressible octets are refused");
        CHECK(sends(sn_client_send_app_compressed, 84, 100), "#12 3: 84 incompressible octets are sent");
        memset(body, 0x5a, sizeof body);
    }
    if (h_wants(argc, argv, 4)) {
        CHECK(sn_client_set_peer_bound(NULL, 100) == SN_CLIENT_ERR, "#12 4: NULL is refused");
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        CHECK(sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_ERR, "#12 4: no session: refused");
        CHECK(open_bound(sizeof hd_raw), "#12 4: established");
        CHECK(sn_client_set_peer_bound(&h_c, 80) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 64, 80) && sends(sn_client_send_app_padded, 65, 0),
              "#12 4: 80 is taken");
        CHECK(sn_client_set_peer_bound(&h_c, 79) == SN_CLIENT_ERR &&
              sn_client_set_peer_bound(&h_c, 1) == SN_CLIENT_ERR, "#12 4: 79 and 1 are refused");
        CHECK(sn_client_max_app_body(&h_c) == 64, "#12 4: and leave the bound as it was");
        CHECK(sn_client_set_peer_bound(&h_c, 0) == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 65, 144), "#12 4: 0 is unknown again");
        /* A new take-control on the same client. */
        CHECK(sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_OK, "#12 4: bound 100 again");
        sn_client_close(&h_c);
        CHECK(sn_client_set_peer_bound(&h_c, 100) == SN_CLIENT_ERR, "#12 4: closed: refused");
        sn_device_release_primary(&dev); sn_device_locks_free(&dev); make_device();
        q_dev_n = q_cli_n = 0;
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        h_run(40);
        CHECK(h_up() && sends(sn_client_send_app, 90, 106), "#12 4: gone after a new take-control");
    }
    if (h_wants(argc, argv, 5)) {
        int a = 0;
        CHECK(first_size(100, &a) == 116 && a == 1 && h_up(),
              "#12 5: a first message of 100 octets is not padded beyond 64");
        CHECK(first_size(65, &a) == 81 && a == 1 && h_up(), "#12 5: nor one of 65");
        CHECK(first_size(64, &a) == 80 && a == 1 && h_up(), "#12 5: one of 64 is padded to 64");
        CHECK(first_size(1, &a) == 80 && a == 1 && h_up(), "#12 5: one of 1 is padded to 64");
        /* The bound unknown, the session as before: padding to every class that fits. */
        CHECK(open_bound(sizeof hd_raw) && sends(sn_client_send_app_padded, 70, 144) &&
              sends(sn_client_send_app_padded, 512, 528) && sends(sn_client_send_app_padded, 513, 529),
              "#12 5: bound not set: padded as before");
    }
    if (h_wants(argc, argv, 6)) {
        h_dev_bound = 100;
        h_client(sizeof s_carry, sizeof s_raw, sizeof s_enc);
        sn_client_set_on_app(&h_c, on_app_sets, NULL);
        sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t);
        sn_device_set_send(&dev, to_cli_no_ack, NULL);
        h_run(40);
        sn_device_set_send(&dev, to_cli, NULL);
        h_run(20);
        CHECK(h_up() && cb_state == SN_CLIENT_AWAIT_PUSH_ACK && cb_rc == SN_CLIENT_OK &&
              sends(sn_client_send_app_padded, 70, 86),
              "#12: the bound can be set from on_app, before the client is ESTABLISHED too");
    }
    return h_done();
}
