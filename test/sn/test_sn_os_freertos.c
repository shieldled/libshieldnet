/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * shieldnet_os_sleep_ms, shieldnet_os_sleep_until_ms and the mutex timeout of
 * the FreeRTOS port, compiled on the host against freertos_fake/. vTaskDelay(n)
 * wakes at the n-th tick from now, the first of which may come at once: it waits
 * between n-1 and n ticks. The contract is "at least ms milliseconds"
 * (shieldnet_os.h).
 */
#include "shieldnet_os.h"

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_timer.h"

#include <stdio.h>

static int failures = 0;
static int delays;
static TickType_t delayed;

#define CHECK(cond, msg)                                                        \
    do {                                                                        \
        if (!(cond)) {                                                          \
            printf("FAIL %s\n", msg);                                           \
            failures++;                                                         \
        } else {                                                                \
            printf("ok   %s\n", msg);                                           \
        }                                                                       \
    } while (0)

void vTaskDelay(TickType_t ticks) { delays++; delayed = ticks; }
static TickType_t until_anchor, until_increment; /* the last vTaskDelayUntil's */
static TickType_t now_ticks;
void vTaskDelayUntil(TickType_t *prev, TickType_t increment) {
    until_anchor = *prev;
    until_increment = increment;
    *prev += increment;
}
TickType_t xTaskGetTickCount(void) { return now_ticks; }
void vTaskSuspend(TaskHandle_t t) { (void)t; }
void vTaskDelete(TaskHandle_t t) { (void)t; }
BaseType_t xTaskCreate(void (*fn)(void *), const char *name, uint32_t stack, void *arg,
                       UBaseType_t prio, TaskHandle_t *out) {
    (void)fn; (void)name; (void)stack; (void)arg; (void)prio; (void)out;
    return 0;
}
BaseType_t xTaskCreatePinnedToCore(void (*fn)(void *), const char *name, uint32_t stack, void *arg,
                                   UBaseType_t prio, TaskHandle_t *out, int core) {
    (void)fn; (void)name; (void)stack; (void)arg; (void)prio; (void)out; (void)core;
    return 0;
}
SemaphoreHandle_t xSemaphoreCreateMutex(void) { return 0; }
SemaphoreHandle_t xSemaphoreCreateBinary(void) { return 0; }
void vSemaphoreDelete(SemaphoreHandle_t s) { (void)s; }
static TickType_t taken;
BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t ticks) { (void)s; taken = ticks; return 0; }
BaseType_t xSemaphoreGive(SemaphoreHandle_t s) { (void)s; return 0; }
int64_t esp_timer_get_time(void) { return 0; }

/* The ticks shieldnet_os_sleep_ms(ms) asks vTaskDelay for. */
static TickType_t ticks_for(uint32_t ms) {
    delays = 0;
    shieldnet_os_sleep_ms(ms);
    return delays == 1 ? delayed : 0;
}

int main(void) {
    const uint64_t hz = configTICK_RATE_HZ;
    int short_sleeps = 0, long_sleeps = 0;
    for (uint32_t ms = 1; ms <= 3000; ms++) {
        uint64_t n = ticks_for(ms);
        /* at least n-1 whole ticks, at most n; both in 1/1000 ticks */
        if (n == 0 || (n - 1) * 1000 < ms * hz) short_sleeps++;
        if (n >= 2 && (n - 2) * 1000 >= ms * hz) long_sleeps++;
    }
    CHECK(short_sleeps == 0, "1 to 3000 ms: the guaranteed part of the delay is at least ms");
    CHECK(long_sleeps == 0, "1 to 3000 ms: and no tick more than that needs");

    TickType_t five = ticks_for(5);
    printf("     sleep_ms(5) at %u Hz -> vTaskDelay(%u)\n", (unsigned)hz, (unsigned)five);
    CHECK(five >= 2, "5 ms waits for a whole tick after the one in progress");
    CHECK(ticks_for(0) == 0 && delays == 1, "0 ms yields");

    /* Past the 32-bit product pdMS_TO_TICKS computes. */
    CHECK((uint64_t)ticks_for(5000000u) * 1000 >= 5000000u * hz, "5000 s does not wrap");
    CHECK((uint64_t)ticks_for(UINT32_MAX) * 1000 >= (UINT32_MAX - (uint64_t)1000) * hz ||
          ticks_for(UINT32_MAX) == portMAX_DELAY, "the longest sleep does not wrap");

    shieldnet_mutex_lock(0, -1);
    CHECK(taken == portMAX_DELAY, "a wait without limit is portMAX_DELAY");
    shieldnet_mutex_lock(0, 1);
    CHECK(taken == 1, "a wait of 1 ms is one tick");
    shieldnet_mutex_lock(0, 0);
    CHECK(taken == 0, "a wait of 0 ms does not wait");

    uint32_t prev = 100;
    shieldnet_os_sleep_until_ms(&prev, 1);
    CHECK(until_increment == 1, "a cadence below one tick waits one tick");
    CHECK(prev == 101, "the caller's accumulator moves by the interval");
    now_ticks = 100000;
    shieldnet_os_sleep_until_ms(&prev, 1000 / configTICK_RATE_HZ);
    CHECK(until_anchor == now_ticks, "a stale anchor is replaced by now");
    TickType_t anchor = now_ticks + 1; /* the wake-up of that call */
    now_ticks = anchor + 1;
    shieldnet_os_sleep_until_ms(&prev, 1000 / configTICK_RATE_HZ);
    CHECK(until_anchor == anchor, "an anchor one tick old is kept");
    now_ticks = anchor + 1 + 49;
    shieldnet_os_sleep_until_ms(&prev, 1000 / configTICK_RATE_HZ);
    CHECK(until_anchor == now_ticks, "one that is 49 ticks old is replaced too");

    printf(failures ? "\nsn_os_freertos: FAILED\n" : "\nsn_os_freertos: all ok\n");
    return failures != 0;
}
