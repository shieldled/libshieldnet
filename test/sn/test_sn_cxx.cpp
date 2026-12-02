/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The public headers used from C++: the types have the layout the C sources were
 * compiled with, and the C functions link. test_sn_cxx_layout.c is the C side. */
#include "shieldnet/sn_agent.h"
#include "shieldnet/sn_agent_dispatch.h"
#include "shieldnet/sn_app_frame.h"
#include "shieldnet/sn_client.h"
#include "shieldnet/sn_demux.h"
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"
#include "shieldnet_os.h"
#include "test_sn_cxx_layout.h"

#include <cstddef>
#include <cstdio>
#include <cstring>

static int failures;

static void check(bool ok, const char *what)
{
    if (!ok) {
        std::printf("FAIL %s\n", what);
        failures++;
    }
}

int main()
{
    size_t c[SN_CXX_LAYOUT_N];
    const size_t cxx[SN_CXX_LAYOUT_N] = { SN_CXX_LAYOUT(alignof) };
    sn_cxx_layout_c(c);
    for (int i = 0; i < SN_CXX_LAYOUT_N; i++) {
        if (c[i] != cxx[i]) {
            std::printf("FAIL layout entry %d: C %zu, C++ %zu\n", i, c[i], cxx[i]);
            failures++;
        }
    }

    /* The allocator's state is the C side's alone; an sn_sender declared in C++
     * must be as large as the one it writes. */
    struct { sn_sender s; uint8_t guard[8]; } sender;
    std::memset(sender.guard, 0xA5, sizeof sender.guard);
    sn_sender_init(&sender.s);
    uint64_t seq = 0;
    check(sn_sender_alloc(&sender.s, &seq) == 1 && seq == 1, "the first sequence number is 1");
    check(sn_sender_alloc(&sender.s, &seq) == 1 && seq == 2, "the second is 2");
    for (size_t i = 0; i < sizeof sender.guard; i++)
        check(sender.guard[i] == 0xA5, "nothing is written past an sn_sender");

    struct { shieldnet_crit_t c; uint8_t guard[8]; } crit;
    std::memset(crit.guard, 0xA5, sizeof crit.guard);
    shieldnet_crit_init(&crit.c);
    shieldnet_crit_enter(&crit.c);
    shieldnet_crit_exit(&crit.c);
    for (size_t i = 0; i < sizeof crit.guard; i++)
        check(crit.guard[i] == 0xA5, "nothing is written past a shieldnet_crit_t");

    /* One function of each header that had no extern "C" block of its own. */
    uint8_t a16[16] = {0}, tuple[18], psk[32] = {1}, id[8] = {2}, k_dev[32] = {0};
    sn_canonical_source(a16, 0x1234, tuple);
    check(tuple[16] == 0x12 && tuple[17] == 0x34, "sn_source.h links");
    sn_derive_kdev(psk, id, k_dev);
    uint8_t zero[32] = {0};
    check(std::memcmp(k_dev, zero, sizeof zero) != 0, "sn_kdf.h links");
    uint8_t env[SN_ENVELOPE_LEN + 1];
    size_t env_len = 0;
    check(sn_seal(k_dev, 1, 1, psk, 1, env, &env_len) == 0 && env_len == sizeof env, "sn_wire.h links");

    /* And of headers that have one: taking the address needs the C name at the link. */
    decltype(&sn_agent_set_now) volatile set_now = sn_agent_set_now;
    check(set_now != nullptr, "sn_agent.h links");
    decltype(&sn_app_rx_init) volatile rx_init = sn_app_rx_init;
    check(rx_init != nullptr, "sn_app_frame.h links");
    decltype(&sn_classify_datagram) volatile classify = sn_classify_datagram;
    check(classify != nullptr, "sn_demux.h links");
    decltype(&sn_device_set_source_check) volatile source_check = sn_device_set_source_check;
    check(source_check != nullptr, "sn_device.h links");
    decltype(&sn_client_free) volatile client_free = sn_client_free;
    check(client_free != nullptr, "sn_client.h links");

    if (failures) return 1;
    std::printf("sn_cxx: ok\n");
    return 0;
}
