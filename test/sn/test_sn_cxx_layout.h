/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The sizes, alignments and offsets that must be the same in C and C++. ALIGN is
 * the language's alignment operator: _Alignof or alignof. */
#ifndef TEST_SN_CXX_LAYOUT_H
#define TEST_SN_CXX_LAYOUT_H

#include <stddef.h>

#define SN_CXX_LAYOUT_N 18
#define SN_CXX_LAYOUT(ALIGN) \
    sizeof(sn_sender), ALIGN(sn_sender), \
    sizeof(shieldnet_crit_t), ALIGN(shieldnet_crit_t), \
    sizeof(sn_primary), ALIGN(sn_primary), \
    sizeof(sn_device), ALIGN(sn_device), \
    sizeof(sn_client_session), ALIGN(sn_client_session), \
    sizeof(sn_client), ALIGN(sn_client), \
    sizeof(sn_agent), ALIGN(sn_agent), \
    offsetof(sn_primary, s2c_seq), offsetof(sn_primary, conv), \
    offsetof(sn_device, rec_lock), offsetof(sn_device, data_ready)

#ifdef __cplusplus
extern "C" {
#endif
void sn_cxx_layout_c(size_t out[SN_CXX_LAYOUT_N]);
#ifdef __cplusplus
}
#endif

#endif
