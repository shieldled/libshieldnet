/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* examples/led_device.c over loopback UDP, with a client promoted between the
 * agent thread's exchange of g_want_bind and its sn_agent_init, or between two
 * steps of a bound agent; with a stream that is lost; and with a response that
 * is refused. */
#include "shieldnet/sn_agent_dispatch.h"
#include "protocol.h"
#include "shieldnet_os.h"

#include <stdatomic.h>
#include <sys/mman.h>

static atomic_int g_want_bind; /* the program's */

static atomic_int promotions;
/* Shared with the test: how often the agent was held, how often a session was
 * ended, how often the agent was stepped after a step that lost its stream, how
 * many responses are to be refused, and how many steps returned SN_AGENT_REFUSED. */
enum { HELD, ENDS, LOST_THEN_STEPPED, REFUSE, REFUSED, N_SHARED };
static atomic_int *shared;
static int lost; /* the agent's last step lost its stream */

static void hold(void) {
    atomic_fetch_add(&shared[HELD], 1);
    for (int i = 0; i < 2000 && !atomic_load(&g_want_bind); i++) shieldnet_os_sleep_ms(5);
}

static sn_env_result count_envelope(sn_device *d, const uint8_t *datagram, size_t len,
                                    const uint8_t a16[16], uint16_t port, uint64_t now_ms) {
    sn_env_result r = sn_handle_envelope(d, datagram, len, a16, port, now_ms);
    if (r == SN_ENV_PROMOTED) atomic_fetch_add(&promotions, 1);
    return r;
}

/* Holds a bind after the first and after the third promotion until the next one
 * has set the flag. */
static int held_init(sn_agent *ag, sn_device *dev, const shieldnet_device_ops_t *ops,
                     uint8_t *raw, size_t raw_size, uint8_t *dec, size_t dec_size,
                     uint8_t *decomp, size_t decomp_size, uint8_t *enc, size_t enc_size) {
    int n = atomic_load(&promotions);
    if (n == 1 || n == 3) hold();
    lost = 0;
    return sn_agent_init(ag, dev, ops, raw, raw_size, dec, dec_size, decomp, decomp_size,
                         enc, enc_size);
}

/* Holds the agent between two steps, after the fourth session's second message,
 * until the next promotion has set the flag. */
static int held_step(sn_agent *ag, uint32_t now_ms, int timeout_ms) {
    static int done;
    if (lost) atomic_fetch_add(&shared[LOST_THEN_STEPPED], 1);
    int r = sn_agent_step(ag, now_ms, timeout_ms);
    if (r < 0 && r != SN_AGENT_REFUSED) lost = 1;
    if (r == SN_AGENT_REFUSED) atomic_fetch_add(&shared[REFUSED], 1);
    if (atomic_load(&promotions) == 4 && r == 1 && ++done == 2) hold();
    return r;
}

static void counted_end(sn_agent *ag) {
    sn_agent_end(ag);
    atomic_fetch_add(&shared[ENDS], 1);
}

/* Refuses a response whole, as a full send queue does: nothing reaches the stream. */
static int refused_respond(sn_agent *ag, uint32_t now_ms, uint8_t kind, const uint8_t *body, size_t len) {
    if (atomic_load(&shared[REFUSE]) > 0) {
        atomic_fetch_sub(&shared[REFUSE], 1);
        return -1;
    }
    return sn_agent_respond(ag, now_ms, kind, body, len);
}

#define sn_agent_init held_init
#define sn_agent_step held_step
#define sn_agent_end counted_end
#define sn_agent_respond refused_respond
#define sn_handle_envelope count_envelope
#define main program_main
#include "../../examples/led_device.c"
#undef main
#undef sn_agent_init
#undef sn_agent_step
#undef sn_agent_end
#undef sn_agent_respond
#undef sn_handle_envelope

#include "udp_program.h"

static up_client C[7];

/* Whether a client gets the reply to its promoting PING and to a later one. */
static int served(up_client *u) {
    up_run(u, 3000, 1);
    int first = u->n;
    up_run(u, 200, 0);
    sn_client_send_app_padded(&u->c, 0x07, NULL, 0, shieldnet_os_now_ms());
    up_run(u, 3000, 2);
    printf("     (%d replies, then %d)\n", first, u->n);
    return first == 1 && u->n == 2;
}

/* Whether the agent is held the nth time, waiting for the next promotion. */
static int held(int n) {
    for (int i = 0; i < 1000 && atomic_load(&shared[HELD]) < n; i++) shieldnet_os_sleep_ms(5);
    return atomic_load(&shared[HELD]) == n;
}

int main(void) {
    shared = mmap(NULL, N_SHARED * sizeof *shared, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 1;
    char *args[] = { "led_device", "-same-host", "127.0.0.1", "0", UP_ID_HEX, NULL };
    if (up_start(program_main, 5, args) != 0) {
        printf("FAIL led_device started\n");
        up_stop();
        return 1;
    }

    CHECK(up_open(&C[0], 1, 0x07, "") && held(1), "a client is promoted, and its bind held");
    CHECK(up_open(&C[1], 1, 0x07, ""), "a second one is promoted before it");
    CHECK(served(&C[1]), "18.6 the second client is served");
    CHECK(up_open(&C[2], 1, 0x07, "") && held(2), "a third one, with the second's session bound");
    CHECK(up_open(&C[3], 1, 0x07, ""), "and a fourth before the third's bind");
    CHECK(served(&C[3]) && held(3), "18.6 the fourth client is served");
    CHECK(up_open(&C[4], 1, 0x07, "") && served(&C[4]),
          "18.6 a fifth one, promoted between two steps, takes over from it");

    /* A header that declares more than the program can read: its stream is lost. */
    CHECK(up_open(&C[5], 1, 0x07, "") && served(&C[5]), "a sixth client is served");
    int ends = atomic_load(&shared[ENDS]); /* this promotion ended the fifth's session */

    /* A refused response costs that response, and nothing else. */
    int replies = C[5].n;
    atomic_store(&shared[REFUSE], 1);
    sn_client_send_app_padded(&C[5].c, 0x07, NULL, 0, shieldnet_os_now_ms());
    for (int i = 0; i < 600 && atomic_load(&shared[REFUSED]) == 0; i++) up_run(&C[5], 5, 0);
    up_run(&C[5], 300, 0);
    CHECK(atomic_load(&shared[REFUSED]) == 1 && C[5].n == replies, "one step refuses its response");
    CHECK(atomic_load(&shared[ENDS]) == ends, "a refused response does not end the session");
    sn_client_send_app_padded(&C[5].c, 0x07, NULL, 0, shieldnet_os_now_ms());
    up_run(&C[5], 3000, replies + 1);
    CHECK(C[5].n == replies + 1 && atomic_load(&shared[ENDS]) == ends &&
          atomic_load(&shared[REFUSED]) == 1, "and the same client is still served");

    uint8_t too_long[PROTOCOL_HEADER_SIZE];
    protocol_marshal_aad(sizeof g_raw + 1, 0, 0x07, 100, too_long);
    CHECK(sn_client_send(&C[5].c, too_long, sizeof too_long, shieldnet_os_now_ms()) == SN_CS_OK,
          "it sends a header that declares more than the device can read");
    up_run(&C[5], 3000, 0);
    CHECK(atomic_load(&shared[ENDS]) == ends + 1, "the lost stream's session is ended, once");
    CHECK(atomic_load(&shared[LOST_THEN_STEPPED]) == 0, "and its agent is not stepped again");
    CHECK(up_open(&C[6], 1, 0x07, "") && served(&C[6]), "a seventh client is served after it");

    for (int i = 0; i < 7; i++) up_close(&C[i]);
    CHECK(up_stop(), "led_device is still running");
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    return 0;
}
