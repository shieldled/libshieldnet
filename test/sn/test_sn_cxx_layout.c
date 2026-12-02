/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The C side of test_sn_cxx.cpp: the layout the library's sources see. */
#include "shieldnet/sn_agent_dispatch.h"
#include "shieldnet/sn_client.h"
#include "shieldnet_os.h"
#include "test_sn_cxx_layout.h"

#include <string.h>

void sn_cxx_layout_c(size_t out[SN_CXX_LAYOUT_N])
{
    const size_t v[SN_CXX_LAYOUT_N] = { SN_CXX_LAYOUT(_Alignof) };
    memcpy(out, v, sizeof v);
}
