/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* host/sn_host.c over loopback UDP: the app echo (argument "app") and the raw
 * echo. An ASan or UBSan report ends the program, which the last check sees. */
#define main program_main
#include "../../host/sn_host.c"
#undef main

#include "udp_program.h"

static up_client A, B;

static void send_app(up_client *u, uint8_t kind, const void *body, size_t len) {
    int rc = sn_client_send_app(&u->c, kind, body, len, shieldnet_os_now_ms());
    if (rc != SN_CS_OK) printf("     (sn_client_send_app -> %d)\n", rc);
}

/* Whether u receives one more message, and it is this one. */
static int echoed(up_client *u, uint32_t type, const void *body, size_t len) {
    int n = u->n;
    up_run(u, 3000, n + 1);
    int ok = u->n == n + 1 && u->type == type && u->len == len && memcmp(u->body, body, len) == 0;
    if (!ok) printf("     (%d messages, the last of type %#x and %zu octets)\n",
                    u->n - n, (unsigned)u->type, u->len);
    return ok;
}

/* A whole frame with a 16-octet body, sealed, whose header says original_size. */
static void send_original(up_client *u, uint32_t original_size) {
    uint8_t f[PROTOCOL_HEADER_SIZE + 16 + CRYPTO_OVERHEAD], body[16] = {0}, nonce[CRYPTO_NONCE_SIZE];
    size_t l = 0;
    uint64_t num = u->c.app_tx.next_msgnum++;
    protocol_marshal_aad(16 + CRYPTO_OVERHEAD, original_size, 0x42, num, f);
    protocol_nonce_from_msgnum(num, nonce);
    crypto_encrypt(u->c.app_tx.key, nonce, body, sizeof body, f, PROTOCOL_HEADER_SIZE,
                   f + PROTOCOL_HEADER_SIZE, &l);
    sn_client_send(&u->c, f, sizeof f, shieldnet_os_now_ms());
}

static void app(void) {
    setenv("SHIELDNET_APP_ECHO", "1", 1);
    char *args[] = { "sn_host", "0", UP_ID_HEX, NULL };
    if (up_start(program_main, 3, args) != 0) { CHECK(0, "sn_host started"); return; }

    CHECK(up_open(&A, 1, 0x42, "first") && (A.n == 1 || echoed(&A, 0x42, "first", 5)) &&
          A.len == 5, "the first client's message is echoed");

    static uint8_t a[8193];
    memset(a, 'a', sizeof a);
    /* The echo of 8192 octets is one write of 8208. */
    if ((8192 + CRYPTO_OVERHEAD) / (SN_WIRE_MTU - 44) + 2 <= SN_SEND_QUEUE_MAX / (SN_WIRE_MTU - 44)) {
        static const size_t lens[] = { 8176, 8177, 8192 };
        static const char *names[] = { "18.1 a compressed message of 8176 octets is echoed",
                                       "18.1 a compressed message of 8177 octets is echoed",
                                       "18.1 a compressed message of 8192 octets is echoed" };
        for (int i = 0; i < 3; i++) {
            sn_client_send_app_compressed(&A.c, 0x43, a, lens[i], shieldnet_os_now_ms());
            CHECK(echoed(&A, 0x43, a, lens[i]), names[i]);
        }
    }
    /* Too long for the program's buffers: dropped, and the next one is echoed. */
    sn_client_send_app_compressed(&A.c, 0x43, a, 8193, shieldnet_os_now_ms());
    send_app(&A, 0x44, "next", 4);
    CHECK(echoed(&A, 0x44, "next", 4), "18.1 one of 8193 octets is dropped, the next one echoed");
    sn_client_send_app_padded(&A.c, 0x45, (const uint8_t *)"padded", 6, shieldnet_os_now_ms());
    CHECK(echoed(&A, 0x45, "padded", 6), "a padded message is echoed at its length");
    send_app(&A, 0x46, NULL, 0);
    CHECK(echoed(&A, 0x46, "", 0), "an empty message is echoed");

    send_original(&A, 0x80000001u);
    send_app(&A, 0x47, "after", 5);
    CHECK(echoed(&A, 0x47, "after", 5),
          "18.2 an OriginalSize above 0x80000000 is dropped, the next message echoed");

    A.c.app_tx.next_msgnum--;
    send_app(&A, 0x48, "again", 5);
    A.c.app_tx.next_msgnum -= 2;
    send_app(&A, 0x48, "lower", 5);
    A.c.app_tx.next_msgnum += 5;
    send_app(&A, 0x49, "higher", 6);
    CHECK(echoed(&A, 0x49, "higher", 6),
          "18.3 only a MessageNum above the last accepted one is echoed");

    /* A second client, and after a session the device had to end, a third. */
    CHECK(up_open(&B, 1, 0x42, "second") && (B.n == 1 || echoed(&B, 0x42, "second", 6)),
          "18.4 a second client's message is echoed");
    send_app(&B, 0x4a, "second again", 12);
    CHECK(echoed(&B, 0x4a, "second again", 12), "18.4 and its next one");
    up_close(&A);
    uint8_t h[PROTOCOL_HEADER_SIZE]; /* a Size the program does not read */
    protocol_marshal_aad(5000, 5000, 0x42, B.c.app_tx.next_msgnum, h);
    sn_client_send(&B.c, h, sizeof h, shieldnet_os_now_ms());
    up_run(&B, 300, 0);
    sn_client_send(&B.c, h, sizeof h, shieldnet_os_now_ms());
    up_run(&B, 300, 0);
    CHECK(B.c.sess_live && ikcp_waitsnd(B.c.sess.kcp) > 0, "18.4 a session whose stream is lost is ended");
    up_close(&B);
    CHECK(up_open(&A, 1, 0x42, "third") && (A.n == 1 || echoed(&A, 0x42, "third", 5)),
          "18.4 and the client after it is served");

    /* Idle for longer than one read of the program waits. */
    up_run(&A, 1500, 0);
    send_app(&A, 0x4a, "still", 5);
    CHECK(echoed(&A, 0x4a, "still", 5), "18.4 an idle session goes on");

    /* Replies that nobody acknowledges fill the send queue, and one is refused
     * whole: nothing of it is in the stream, so the session goes on. */
    int before = A.n, sent = 0;
    for (; sent < 4; sent++) {
        sn_client_send_app_compressed(&A.c, 0x43, a, 8192, shieldnet_os_now_ms());
        shieldnet_os_sleep_ms(40);
        sn_client_tick(&A.c, shieldnet_os_now_ms());
    }
    shieldnet_os_sleep_ms(SN_SEND_BLOCKED_MS + 1000);
    send_app(&A, 0x4b, "more", 4);
    uint32_t s = shieldnet_os_now_ms();
    while (A.type != 0x4b && shieldnet_os_now_ms() - s < 15000) up_run(&A, 20, 0);
    printf("     (%d of %d replies)\n", A.n - before - (A.type == 0x4b), sent);
    CHECK(A.type == 0x4b && A.len == 4 && memcmp(A.body, "more", 4) == 0,
          "18.4 a refused reply leaves the session, the next message is echoed");
    CHECK(A.n - before - 1 < sent, "18.4 and a reply was refused");
    up_close(&A);
    CHECK(up_open(&B, 1, 0x42, "fourth") && (B.n == 1 || echoed(&B, 0x42, "fourth", 6)),
          "18.4 and the client after it is served too");
    up_close(&B);
}

/* Sends more than the device can have unacknowledged and reads nothing, straight
 * through KCP, past the client's own send queue bound. Returns the octets sent,
 * the 10 of the promoting message included. */
static int flood(up_client *u) {
    int n = SN_SEND_QUEUE_MAX / (SN_WIRE_MTU - 44) + 8;
    ikcp_wndsize(u->c.sess.kcp, 128, 0);
    for (int i = 0; i < n; i++) {
        ikcp_send(u->c.sess.kcp, "AAAAAAAAAA", 10);
        ikcp_update(u->c.sess.kcp, shieldnet_os_now_ms());
        ikcp_flush(u->c.sess.kcp);
        shieldnet_os_sleep_ms(40);
    }
    return 10 * (n + 1);
}

static void raw(void) {
    unsetenv("SHIELDNET_APP_ECHO");
    char *args[] = { "sn_host", "0", UP_ID_HEX, NULL };
    if (up_start(program_main, 3, args) != 0) { CHECK(0, "sn_host started"); return; }

    /* A client that reads what it has sent gets all of it, held or not. */
    int in = up_open(&A, 0, 0, "AAAAAAAAAA");
    CHECK(in, "a client is admitted");
    if (!in) return;
    int n = flood(&A);
    up_run(&A, 5000, n);
    CHECK(A.n == n, "a held message is sent when there is room");
    up_close(&A);

    in = up_open(&A, 0, 0, "AAAAAAAAAA");
    CHECK(in, "the first client is admitted");
    if (!in) return;
    flood(&A);
    CHECK(up_open(&B, 0, 0, "BBBBBBBBBB"), "a second client is admitted");
    up_run(&B, 3000, 10);
    up_run(&B, 200, 0);
    printf("     (received \"%.*s\")\n", B.n, (const char *)B.body);
    CHECK(B.n == 10 && memcmp(B.body, "BBBBBBBBBB", 10) == 0,
          "18.5 a client receives its own octets only");
    sn_client_send(&B.c, (const uint8_t *)"CCCCC", 5, shieldnet_os_now_ms());
    up_run(&B, 3000, 15);
    CHECK(B.n == 15 && memcmp(B.body + 10, "CCCCC", 5) == 0, "18.5 and goes on being served");
    up_close(&A);
    up_close(&B);
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 1;
    if (argc > 1 && strcmp(argv[1], "app") == 0) app(); else raw();
    CHECK(up_stop(), "sn_host is still running");
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    return 0;
}
