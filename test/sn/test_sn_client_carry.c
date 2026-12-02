/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* A client never loses a healthy session to the size of its carry buffer: every
 * carry_size that is accepted survives whatever a conforming device sends, and
 * the documented minimum is accepted. raw is 528, the documented minimum. */
#include "client_e2e_harness.h"

#define RAW 528
#define MSS (SN_WIRE_MTU - 44)
/* One octet less than a whole frame, and one KCP segment on top of it. */
#define CARRY_MIN (PROTOCOL_HEADER_SIZE + RAW - 1 + MSS)

static const size_t carries[] = { PROTOCOL_HEADER_SIZE + RAW, 700, 1200, CARRY_MIN - 1, CARRY_MIN };
#define N_CARRIES (sizeof carries / sizeof carries[0])

static void op_get_status(void *ctx, shieldnet_device_status_t *out) {
    (void)ctx;
    memset(out, 0, sizeof *out);
}
static void op_get_geometry(void *ctx, shieldnet_device_geometry_t *out) {
    (void)ctx;
    out->num_strips = 4; out->leds_per_strip = 16; out->led_bpp = 3; out->max_payload = 4096;
}
static void op_get_tx_scratch(void *ctx, uint8_t **buf, size_t *cap) {
    static uint8_t scratch[2048];
    (void)ctx;
    *buf = scratch; *cap = sizeof scratch;
}

/* n of one command together, for n up to 23, at every carry: the session stays
 * up and each command gets its `replies` answers, or the size is refused. */
static void together(uint8_t kind, int replies, const char *what) {
    for (size_t i = 0; i < N_CARRIES; i++) {
        char msg[160];
        int up = h_open(carries[i], RAW, sizeof s_enc), sent = 0, got = 0;
        int refused = h_c.state == SN_CLIENT_IDLE && sn_client_get_end_reason(&h_c) == SN_CLIENT_END_NONE;
        for (int n = 1; up && n <= 23; n++) {
            int before = app_count;
            for (int k = 0; k < n; k++)
                if (sn_client_send_app_padded(&h_c, kind, NULL, 0, h_t) == SN_CS_OK) sent++;
            h_run(30);
            got += app_count - before;
            up = h_up();
        }
        printf("     carry %zu: refused %d, sent %d, answers %d, end reason %d\n", carries[i], refused,
               sent, got, (int)sn_client_get_end_reason(&h_c));
        snprintf(msg, sizeof msg, "%s: carry %zu is refused or enough", what, carries[i]);
        CHECK(refused || (up && sent == 23 * 24 / 2 && got == sent * replies), msg);
        if (carries[i] == CARRY_MIN) {
            snprintf(msg, sizeof msg, "%s: the minimum, %zu, is accepted", what, carries[i]);
            CHECK(!refused, msg);
        }
    }
}

/* One message of the device's, unpadded, as sn_agent_respond writes one: `frame`
 * octets on the stream, header included. */
static int dev_frame(size_t frame) {
    static uint8_t body[RAW], ct[RAW];
    size_t len = frame - PROTOCOL_HEADER_SIZE - CRYPTO_OVERHEAD, ol = 0;
    uint8_t nonce[CRYPTO_NONCE_SIZE], aad[PROTOCOL_HEADER_SIZE];
    if (sn_primary_next_s2c_msgnum(ag.io_st.dev, ag.io_st.gen, &ag.tx.next_msgnum) != 0) return 0;
    uint64_t mn = ag.tx.next_msgnum++;
    protocol_nonce_from_msgnum(mn, nonce);
    protocol_marshal_aad((uint32_t)(len + CRYPTO_OVERHEAD), (uint32_t)len, 0x84, mn, aad);
    sn_agent_set_now(&ag.io_st, h_t);
    return crypto_encrypt(ag.tx.key, nonce, body, len, aad, sizeof aad, ct, &ol) == 0 &&
           protocol_write_message(&ag.io, 0x84, mn, ct, (uint32_t)ol, (uint32_t)len) == 0;
}

/* The stream of the worst case: a segment ends one octet short of the end of a
 * whole-sized frame, and the next segment is full. Returns the frames sent. */
static int dev_worst_case(void) {
    const size_t whole = PROTOCOL_HEADER_SIZE + RAW;
    size_t lead = 0;
    int n = 0;
    for (size_t end = MSS; lead == 0; end += MSS)
        if (end >= whole - 1 + 36) lead = end - (whole - 1);
    while (lead > 0) {                                /* frames of 36 octets or more */
        size_t f = lead > whole ? whole : lead;
        if (lead - f > 0 && lead - f < 36) f -= 36;
        if (!dev_frame(f)) return -1;
        lead -= f; n++;
    }
    for (size_t after = 0; after < whole + MSS; after += whole, n++)
        if (!dev_frame(whole)) return -1;
    return n;
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    h_ops.get_status = op_get_status;
    h_ops.get_geometry = op_get_geometry;
    h_ops.get_tx_scratch = op_get_tx_scratch;

    if (h_wants(argc, argv, 1)) together(0x07, 1, "#9 1: PING");
    if (h_wants(argc, argv, 2)) {
        together(0x08, 2, "#9 2: GET_STATUS");
        together(0x0a, 2, "#9 2: GET_DEVICE_INFO");
    }
    if (h_wants(argc, argv, 3)) {
        for (size_t i = 0; i < N_CARRIES; i++) {
            char msg[160];
            if (!h_open(carries[i], RAW, sizeof s_enc)) {           /* refused */
                CHECK(carries[i] != CARRY_MIN, "#9 3: not the minimum");
                continue;
            }
            int before = app_count, n = dev_worst_case();
            h_run(30);
            printf("     carry %zu: %d of %d frames delivered, end reason %d\n", carries[i],
                   app_count - before, n, (int)sn_client_get_end_reason(&h_c));
            snprintf(msg, sizeof msg, "#9 3: carry %zu: every frame of a segment that completes one "
                     "and starts another is delivered", carries[i]);
            CHECK(n > 2 && h_up() && app_count - before == n, msg);
        }
    }
    if (h_wants(argc, argv, 4)) {
        CHECK(h_client(CARRY_MIN - 1, RAW, sizeof s_enc) == SN_CLIENT_ERR &&
              sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t) == SN_CLIENT_ERR,
              "#9 4: one octet below the minimum is refused, and so is the take-control");
        CHECK(h_client(CARRY_MIN, RAW, sizeof s_enc) == SN_CLIENT_OK, "#9 4: the minimum is accepted");
        CHECK(sn_client_set_app_buffers(&h_c, s_carry, CARRY_MIN, s_raw, RAW + 1, s_dec, sizeof s_dec,
                                        s_dcmp, sizeof s_dcmp, s_enc, sizeof s_enc) == SN_CLIENT_ERR &&
              h_c.raw_size == RAW && h_c.carry_size == CARRY_MIN,
              "#9 4: it grows with raw_size; a refused call leaves what was bound");
        CHECK(sn_client_set_app_buffers(&h_c, s_carry, sizeof s_carry, s_raw, SIZE_MAX, s_dec,
                                        sizeof s_dec, s_dcmp, sizeof s_dcmp, s_enc,
                                        sizeof s_enc) == SN_CLIENT_ERR && h_c.raw_size == RAW,
              "#9 4: whatever raw_size is");
        CHECK(sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t) == SN_CLIENT_IN_PROGRESS,
              "#9 4: which still takes control");
        sn_client_close(&h_c);
        CHECK(sn_client_set_app_buffers(&h_c, NULL, 0, NULL, 0, NULL, 0, NULL, 0, NULL, 0) == SN_CLIENT_OK &&
              sn_client_take_control_app(&h_c, 0x07, NULL, 0, h_t) == SN_CLIENT_ERR,
              "#9 4: no buffers turn the app layer off, as before");
    }
    return h_done();
}
