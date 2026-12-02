/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * test_sn_client_e2e.c's two ends and queues, for a test with a main of its
 * own: one client with buffers of chosen sizes against one device whose
 * receive bound is chosen too. h_run moves both, 20 ms a round.
 */
#ifndef SN_TEST_CLIENT_E2E_HARNESS_H
#define SN_TEST_CLIENT_E2E_HARNESS_H

#include <stdlib.h>

#define main e2e_main
#include "test_sn_client_e2e.c"
#undef main

static sn_client h_c;
static uint32_t h_t = 100000;
static shieldnet_device_ops_t h_ops;
static uint8_t hd_raw[8192], hd_dec[8192], hd_dcmp[8192], hd_enc[8192];
static int h_made;                           /* h_client has run: there is something to free */
static size_t h_dev_bound = sizeof hd_raw;   /* the device's receive bound (its envelope) */

/* The Size of the frame the client last staged: the first field of raw. Valid
 * until it next receives one. */
static inline uint32_t h_staged_size(void) {
    return ((uint32_t)s_raw[0] << 24) | ((uint32_t)s_raw[1] << 16) |
           ((uint32_t)s_raw[2] << 8) | s_raw[3];
}

static void h_round(void) {
    h_t += 20;
    pump_device(h_t);
    if (!g_bound && dev.primary.active) {
        sn_agent_init(&ag, &dev, &h_ops, hd_raw, h_dev_bound, hd_dec, h_dev_bound,
                      hd_dcmp, h_dev_bound, hd_enc, sizeof hd_enc);
        g_bound = 1;
    }
    if (g_bound == 1) {
        g_now = h_t;
        int r = sn_agent_step(&ag, h_t, 1);
        /* Everything that has arrived, but not more replies than the queue holds:
         * a full one blocks the agent, and nothing here would drain it. */
        for (int k = 0; k < 64 && r == 1 && ikcp_waitsnd(dev.primary.kcp) < 3; k++)
            r = sn_agent_step(&ag, h_t, 0);
        if (r < 0) { sn_agent_end(&ag); g_bound = 2; }   /* as sn_agent_dispatch.h requires */
    }
    pump_device(h_t);
    pump_client(&h_c, h_t);
    sn_client_tick(&h_c, h_t);
}
static void h_run(int rounds) { while (rounds-- > 0) h_round(); }

/* A fresh device and an IDLE client with buffers of these sizes. Returns what
 * sn_client_set_app_buffers did. */
static int h_client(size_t carry_size, size_t raw_size, size_t enc_size) {
    if (h_made) {
        sn_client_free(&h_c);
        sn_device_release_primary(&dev);
        sn_device_locks_free(&dev);
    }
    h_made = 1;
    make_device();
    q_dev_n = q_cli_n = 0;
    h_ops.send_response = dev_send_response;
    sn_client_config cf;
    memset(&cf, 0, sizeof cf);
    memcpy(cf.psk, PSK, 32);
    memcpy(cf.device_id, DEVICE_ID, 8);
    uint8_t src[16];
    v4m(src, 2);
    sn_canonical_source(src, PORT, cf.own_source);
    cf.conv = 0xE2EC77u;
    cf.rand_fill = cli_rand;
    sn_client_init(&h_c, &cf);
    sn_client_set_send(&h_c, to_dev, NULL);
    sn_client_set_on_app(&h_c, on_app, NULL);
    return sn_client_set_app_buffers(&h_c, s_carry, carry_size, s_raw, raw_size,
                                     s_dec, sizeof s_dec, s_dcmp, sizeof s_dcmp, s_enc, enc_size);
}

/* Admit it with a padded PING and let everything settle. 1 if ESTABLISHED. */
static int h_open(size_t carry_size, size_t raw_size, size_t enc_size) {
    h_client(carry_size, raw_size, enc_size);
    if (sn_client_take_control_app_padded(&h_c, 0x07, NULL, 0, h_t) != SN_CLIENT_IN_PROGRESS) return 0;
    h_run(40);
    return sn_client_get_state(&h_c) == SN_CLIENT_ESTABLISHED;
}

/* The session is up at both ends. */
static int h_up(void) {
    return sn_client_get_state(&h_c) == SN_CLIENT_ESTABLISHED && g_bound == 1 && dev.primary.active;
}

/* argv[1], if given, selects one case: run them singly or all. */
static int h_wants(int argc, char **argv, int n) { return argc < 2 || atoi(argv[1]) == n; }

static int h_done(void) {
    if (!h_made) { printf("no such case\n"); return 2; }
    sn_client_free(&h_c);
    sn_device_release_primary(&dev);
    sn_device_locks_free(&dev);
    if (failures) { printf("%d FAILURES\n", failures); return 1; }
    printf("all cases pass\n");
    return 0;
}

#endif /* SN_TEST_CLIENT_E2E_HARNESS_H */
