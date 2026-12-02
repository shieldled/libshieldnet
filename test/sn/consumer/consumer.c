/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "shieldnet/sn_client.h"

int main(void)
{
    sn_client c;
    sn_client_config cfg = {0};
    return sn_client_init(&c, &cfg) == SN_CLIENT_OK ? 0 : 1;
}
