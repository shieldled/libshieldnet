/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Message layer 6.2 item 2, client side: a message whose size class does not
 * fit the client's own buffers is sent unpadded, not refused. */
#include "client_e2e_harness.h"

static uint8_t body[600];

/* One padded send: accepted with this Size and answered, or (want_size 0)
 * refused. The session is up after it either way. */
static int sends(size_t len, uint32_t want_size) {
    int before = app_count;
    int rc = sn_client_send_app_padded(&h_c, 0x07, body, len, h_t);
    uint32_t size = rc == SN_CS_OK ? h_staged_size() : 0;
    h_run(20);
    int answered = app_count - before;
    printf("     body %zu: rc %d, Size %u, answered %d\n", len, rc, (unsigned)size, answered);
    return size == want_size && answered == (want_size != 0) && h_up();
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    memset(body, 0x5a, sizeof body);

    if (h_wants(argc, argv, 1)) {
        CHECK(h_open(sizeof s_carry, 528, 528), "#11 1: raw 528, enc 528: established");
        CHECK(sends(300, 316), "#11 1: 300 octets go out unpadded and are answered");
        CHECK(sends(257, 273), "#11 1: 257 octets too");
        CHECK(sends(492, 508), "#11 1: and 492, the most raw_size holds");
    }
    if (h_wants(argc, argv, 2)) {
        CHECK(h_open(sizeof s_carry, 2048, 300), "#11 2: raw 2048, enc 300: established");
        CHECK(sends(257, 273), "#11 2: 257 octets go out unpadded and are answered");
        CHECK(sends(284, 300), "#11 2: and 284, the most enc_size holds");
    }
    /* Guards: what did fit before is sent as before. */
    if (h_wants(argc, argv, 3)) {
        CHECK(h_open(sizeof s_carry, 528, 528), "#11 3: raw 528, enc 528: established");
        CHECK(sends(65, 144), "#11 3: 65 octets are padded to 128");
        CHECK(sends(256, 272), "#11 3: 256 octets are padded to 256");
        CHECK(sends(493, 0), "#11 3: 493 octets do not fit raw_size unpadded: refused");
        CHECK(sends(0, 80), "#11 3: the session goes on");
        CHECK(h_open(sizeof s_carry, 2048, 300), "#11 3: raw 2048, enc 300: established");
        CHECK(sends(285, 0), "#11 3: 285 octets do not fit enc_size unpadded: refused");
        /* The limits themselves: 20 + 512 + 16 = 548 and 512 + 16 = 528. */
        CHECK(h_open(sizeof s_carry, 548, 528), "#11 3: raw 548, enc 528: established");
        CHECK(sends(300, 528), "#11 3: 300 octets are padded to 512 where that just fits");
        CHECK(h_open(sizeof s_carry, 547, 528), "#11 3: raw 547, enc 528: established");
        CHECK(sends(300, 316), "#11 3: and not where raw_size is one octet short");
        CHECK(h_open(sizeof s_carry, 548, 527), "#11 3: raw 548, enc 527: established");
        CHECK(sends(300, 316), "#11 3: or enc_size is");
    }
    return h_done();
}
