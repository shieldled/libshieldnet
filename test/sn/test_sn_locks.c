/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* sn_device_locks_init when the port cannot create the mutex or the signal. */
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"

#include "client_helper.h"
#include "os_fail.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

static uint8_t PSK[32];
static uint8_t DEVICE_ID[8] = {1,2,3,4,5,6,7,8};
static sn_device dev;
static sn_prefix local[1];
static uint8_t src[16];

static void v4(uint8_t a[16], uint8_t last) {
    memset(a, 0, 16);
    a[10] = a[11] = 0xff; a[12] = 192; a[13] = 168; a[14] = 4; a[15] = last;
}

static void make_device(void) {
    uint8_t cs[32], ae[8] = {0,1,2,3,4,5,6,7}, kd[32];
    memset(cs, 0x22, 32);
    v4(local[0].a16, 1); local[0].is_v4 = 1; local[0].bits = 24;
    sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(&dev, kd, DEVICE_ID, cs, ae, local, 1, 8000);
}

/* The device's answer to a valid INIT. */
static size_t answer_init(void) {
    uint8_t nonce[24], init[SN_INIT_LEN], r[SN_RETRY_LEN];
    memset(nonce, 0xAB, 24);
    ch_init(PSK, DEVICE_ID, nonce, init);
    return sn_handle_init(&dev, init, SN_INIT_LEN, src, 5000, 8000, r);
}

/* Claim 1 of issue 17, for one allocation that fails. */
static void fails(int mutex, int signal, const char *what) {
    char m[160];
#define MSG(t) (snprintf(m, sizeof m, "17.1 %s: %s", what, t), m)
    make_device();
    os_fail_mutex = mutex; os_fail_signal = signal;
    CHECK(sn_device_locks_init(&dev) == -1, MSG("-1"));
    os_fail_mutex = os_fail_signal = 0;
    CHECK(dev.kcp_lock == NULL && dev.data_ready == NULL && os_live == 0,
          MSG("whatever was created is released"));
    CHECK(answer_init() == 0, MSG("the device admits nobody"));
    CHECK(sn_device_start_tick(&dev, 10) == -1 && os_live == 0, MSG("no tick is started"));
    sn_device_locks_free(&dev);
    CHECK(os_live == 0, MSG("sn_device_locks_free frees nothing twice"));
}

/* sn_device_locks_init and init_failed, and the flag the two calls leave. */
static void locks_flag_cases(void) {
    uint8_t zero[32] = {0}, ae[8] = {0,1,2,3,4,5,6,7};
    sn_device_init_kdev(&dev, zero, DEVICE_ID, zero, ae, local, 1, 8000);
    os_fail_mutex = 1;
    CHECK(sn_device_locks_init(&dev) == -1, "a device without keys: the first locks_init fails");
    os_fail_mutex = 0;
    CHECK(sn_device_locks_init(&dev) == 0 && dev.init_failed,
          "a device without keys stays failed through a repeated locks_init");
    sn_device_locks_free(&dev);
    make_device();
    CHECK(sn_device_locks_init(&dev) == 0 && dev.locks_ready == 1,
          "the flag locks_ready is set once the locks exist");
    sn_device_locks_free(&dev);
    CHECK(dev.locks_ready == 0, "the flag locks_ready is cleared by sn_device_locks_free");
}

int main(void) {
    if (sodium_init() < 0) { printf("sodium\n"); return 1; }
    memset(PSK, 0x11, 32);
    v4(src, 2);

    fails(1, 0, "no mutex");
    fails(0, 1, "no signal");
    fails(1, 1, "neither");

    /* With memory again, the call can be repeated: the device serves. */
    make_device();
    os_fail_signal = 1;
    CHECK(sn_device_locks_init(&dev) == -1, "17.1 repeated: -1");
    os_fail_signal = 0;
    CHECK(sn_device_locks_init(&dev) == 0 && answer_init() == SN_RETRY_LEN,
          "17.1 repeated: 0, and an INIT is answered");
    sn_device_locks_free(&dev);

    /* But not a device that sn_device_init_kdev left failed. */
    {
        uint8_t zero[32] = {0}, ae[8] = {0,1,2,3,4,5,6,7};
        sn_device_init_kdev(&dev, zero, DEVICE_ID, zero, ae, local, 1, 8000);
        CHECK(sn_device_locks_init(&dev) == 0 && answer_init() == 0 && dev.init_failed,
              "17.1 a device without keys admits nobody with its locks either");
        sn_device_locks_free(&dev);
    }

    make_device();
    CHECK(sn_device_locks_init(&dev) == 0, "17.1 success: 0");
    CHECK(dev.kcp_lock != NULL && dev.data_ready != NULL, "17.1 success: both are created");
    CHECK(answer_init() == SN_RETRY_LEN, "17.1 success: an INIT is answered");
    CHECK(sn_device_start_tick(&dev, 10) == 0, "17.1 success: the tick starts");
    sn_device_stop_tick();
    sn_device_locks_free(&dev);
    CHECK(os_live == 0, "17.1 success: everything is released");

    locks_flag_cases();
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    printf("all lock-creation cases pass\n");
    return 0;
}
