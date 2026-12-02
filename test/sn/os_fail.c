/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#define shieldnet_mutex_create   port_mutex_create
#define shieldnet_mutex_destroy  port_mutex_destroy
#define shieldnet_signal_create  port_signal_create
#define shieldnet_signal_destroy port_signal_destroy
#define shieldnet_signal_wait    port_signal_wait
#ifdef _WIN32
#include "../../port/shieldnet_os_win32.c"
#else
#include "../../port/shieldnet_os_posix.c"
#endif
#undef shieldnet_mutex_create
#undef shieldnet_mutex_destroy
#undef shieldnet_signal_create
#undef shieldnet_signal_destroy
#undef shieldnet_signal_wait

#include "os_fail.h"

int os_fail_mutex, os_fail_signal, os_live, os_early_ms;

shieldnet_mutex_t *shieldnet_mutex_create(void);
void shieldnet_mutex_destroy(shieldnet_mutex_t *m);
shieldnet_signal_t *shieldnet_signal_create(void);
void shieldnet_signal_destroy(shieldnet_signal_t *s);
bool shieldnet_signal_wait(shieldnet_signal_t *s, int32_t timeout_ms);

shieldnet_mutex_t *shieldnet_mutex_create(void) {
    shieldnet_mutex_t *m = os_fail_mutex ? NULL : port_mutex_create();
    if (m) os_live++;
    return m;
}
void shieldnet_mutex_destroy(shieldnet_mutex_t *m) {
    if (m) os_live--;
    port_mutex_destroy(m);
}
shieldnet_signal_t *shieldnet_signal_create(void) {
    shieldnet_signal_t *s = os_fail_signal ? NULL : port_signal_create();
    if (s) os_live++;
    return s;
}
void shieldnet_signal_destroy(shieldnet_signal_t *s) {
    if (s) os_live--;
    port_signal_destroy(s);
}

/* A timed wait that ends os_early_ms before its timeout, as one can on Windows
 * and FreeRTOS, which count a timeout in whole ticks. */
bool shieldnet_signal_wait(shieldnet_signal_t *s, int32_t timeout_ms) {
    if (os_early_ms > 0 && timeout_ms > os_early_ms) timeout_ms -= os_early_ms;
    return port_signal_wait(s, timeout_ms);
}
