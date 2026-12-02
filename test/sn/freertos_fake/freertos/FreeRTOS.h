/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Stand-ins for the FreeRTOS and ESP-IDF headers port/shieldnet_os_freertos.c
 * includes, so a host test can compile it (test_sn_os_freertos.c). */
#pragma once

#include <stdint.h>

#ifndef configTICK_RATE_HZ
#define configTICK_RATE_HZ 100
#endif

typedef uint32_t TickType_t;
typedef int BaseType_t;
typedef unsigned UBaseType_t;
typedef struct { int x[2]; } portMUX_TYPE;

#define portMUX_INITIALIZER_UNLOCKED { { 0, 0 } }
#define portMAX_DELAY ((TickType_t)0xffffffffu)
/* As in FreeRTOS's projdefs.h: the product is a TickType_t. */
#define pdMS_TO_TICKS(ms) ((TickType_t)(((TickType_t)(ms) * (TickType_t)configTICK_RATE_HZ) / (TickType_t)1000u))
#define pdTRUE 1
#define pdPASS 1
#define portENTER_CRITICAL(m) ((void)(m))
#define portEXIT_CRITICAL(m)  ((void)(m))
