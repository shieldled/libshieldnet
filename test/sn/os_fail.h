/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The OS port (os_fail.c links it) with creations that fail on request. */
#ifndef OS_FAIL_H
#define OS_FAIL_H

extern int os_fail_mutex, os_fail_signal; /* non-zero: the create returns NULL */
extern int os_live;                       /* mutexes and signals created and not destroyed */
extern int os_early_ms;                   /* non-zero: a timed signal wait ends this many ms early */

#endif
