/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* §6.2 FINISH -> ADMIT: mirrors goshieldnet/v1/device_finish_test.go. Full
 * admission with client/device key agreement, verbatim resend, rejections,
 * replace + oldest-slot eviction. */
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"

#include "client_helper.h"

#include <sodium.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;
#define CHECK(c, m) do { if(!(c)){printf("FAIL %s\n",m);failures++;} else printf("ok   %s\n",m); } while(0)

static uint8_t PSK[32];
static uint8_t DEVICE_ID[8] = {1,2,3,4,5,6,7,8};

static void v4mapped(uint8_t a[16], uint8_t b, uint8_t c, uint8_t dd, uint8_t e) {
    memset(a, 0, 16); a[10]=0xff; a[11]=0xff; a[12]=b; a[13]=c; a[14]=dd; a[15]=e;
}

/* deterministic ephemeral source */
static uint8_t g_fill = 0x42;
static void fixed_rand(void *ctx, uint8_t *buf, size_t n) { (void)ctx; memset(buf, g_fill, n); }

static void make_device(sn_device *dev, sn_prefix *local) {
    memset(PSK, 0x11, 32);
    uint8_t cookie_secret[32]; memset(cookie_secret, 0x22, 32);
    uint8_t ae[8] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77};
    v4mapped(local[0].a16, 192,168,4,1); local[0].is_v4=1; local[0].bits=24;
    uint8_t kd[32]; sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(dev, kd, DEVICE_ID, cookie_secret, ae, local, 1, 8000);
    dev->rand_fill = fixed_rand;
}

/* Build the FINISH a client would send after this RETRY with e_c private key.
 * Was a local copy of the admission sequence; now the shared helper. */
static void client_finish(const uint8_t nonce[24], const uint8_t ec_priv[32],
                          const uint8_t retry[SN_RETRY_LEN],
                          uint8_t fin[SN_FINISH_LEN], uint8_t ec_pub_out[32]) {
    ch_finish(PSK, DEVICE_ID, nonce, retry, ec_priv, fin, ec_pub_out);
}

static void make_init(const sn_device *dev, const uint8_t nonce[24], uint8_t init[SN_INIT_LEN]) {
    (void)dev;
    ch_init(PSK, DEVICE_ID, nonce, init);
}

/* run INIT->RETRY->FINISH from a given source port; returns admit len */
static size_t admit_from(sn_device *dev, uint16_t port, uint8_t ec_fill, uint64_t now,
                         uint8_t admit[SN_ADMIT_LEN]) {
    uint8_t nonce[24]; memset(nonce, 0xAB, 24);
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    uint8_t init[SN_INIT_LEN]; make_init(dev, nonce, init);
    uint8_t retry[SN_RETRY_LEN];
    sn_handle_init(dev, init, SN_INIT_LEN, src, port, now, retry);
    uint8_t ec_priv[32]; memset(ec_priv, ec_fill, 32);
    uint8_t fin[SN_FINISH_LEN];
    client_finish(nonce, ec_priv, retry, fin, NULL);
    return sn_handle_finish(dev, fin, SN_FINISH_LEN, src, port, now, admit);
}

static int find_tuple(const sn_device *d, uint16_t port) {
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    uint8_t tuple[18]; sn_canonical_source(src, port, tuple);
    for (int i = 0; i < SN_PENDING_SLOTS; i++)
        if (d->pending[i].used && memcmp(d->pending[i].tuple, tuple, 18) == 0) return i;
    return -1;
}

/* An ephemeral source that counts its draws. */
static int g_fill_calls;
static void counting_rand(void *ctx, uint8_t *buf, size_t n) {
    (void)ctx;
    g_fill_calls++;
    memset(buf, g_fill, n);
}

/* An ephemeral source during whose first draw another FINISH is handled. */
static sn_device *g_other_dev;
static uint8_t g_other_fin[SN_FINISH_LEN];
static uint16_t g_other_port;
static uint64_t g_other_now;
static int g_other_busy;
static size_t g_other_len;
static void other_finish_rand(void *ctx, uint8_t *buf, size_t n) {
    (void)ctx;
    if (!g_other_busy) {
        g_other_busy = 1;
        uint8_t src[16]; v4mapped(src, 192,168,4,2);
        uint8_t admit[SN_ADMIT_LEN];
        g_other_len = sn_handle_finish(g_other_dev, g_other_fin, SN_FINISH_LEN, src,
                                       g_other_port, g_other_now, admit);
        g_other_busy = 0;
    }
    memset(buf, g_fill, n);
}

static void make_device_at(sn_device *dev, sn_prefix *local, uint64_t now) {
    memset(PSK, 0x11, 32);
    uint8_t cookie_secret[32]; memset(cookie_secret, 0x22, 32);
    uint8_t ae[8] = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77};
    v4mapped(local[0].a16, 192,168,4,1); local[0].is_v4=1; local[0].bits=24;
    uint8_t kd[32]; sn_derive_kdev(PSK, DEVICE_ID, kd);
    sn_device_init_kdev(dev, kd, DEVICE_ID, cookie_secret, ae, local, 1, now);
    dev->rand_fill = fixed_rand;
}

static size_t retry_for(sn_device *d, const uint8_t nonce[24], uint16_t port, uint64_t now,
                        uint8_t retry[SN_RETRY_LEN]) {
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    uint8_t init[SN_INIT_LEN]; make_init(d, nonce, init);
    return sn_handle_init(d, init, SN_INIT_LEN, src, port, now, retry);
}

static void admission_check_cases(void) {
    uint8_t nonce[24]; memset(nonce, 0xAB, 24);
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    uint16_t port = 5000;
    uint8_t ec_priv[32]; memset(ec_priv, 0x07, 32);
    uint8_t ec_pub[32]; crypto_scalarmult_base(ec_pub, ec_priv);
    uint8_t admit[SN_ADMIT_LEN], retry[SN_RETRY_LEN];

    /* ── INIT and FINISH are exactly 256 octets (§3.5): trailing octets are refused ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        uint8_t init[SN_INIT_LEN + 1]; memset(init, 0, sizeof init);
        make_init(&d, nonce, init);
        CHECK(sn_handle_init(&d, init, SN_INIT_LEN + 1, src, port, 8000, retry) == 0,
              "a 257-octet INIT is dropped");
        CHECK(sn_handle_init(&d, init, SN_INIT_LEN, src, port, 8000, retry) == SN_RETRY_LEN,
              "the same INIT at 256 octets is answered (control)");
        uint8_t fin[SN_FINISH_LEN + 1]; memset(fin, 0, sizeof fin);
        client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN + 1, src, port, 8000, admit) == 0,
              "a 257-octet FINISH is dropped");
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN,
              "the same FINISH at 256 octets is admitted (control)");
    }

    /* ── init_mac is compared over all 16 octets ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        uint8_t init[SN_INIT_LEN]; make_init(&d, nonce, init);
        int dropped = 0;
        for (int i = 0; i < 16; i++) {
            init[42 + i] ^= 0x01;
            dropped += sn_handle_init(&d, init, SN_INIT_LEN, src, port, 8000, retry) == 0;
            init[42 + i] ^= 0x01;
        }
        CHECK(dropped == 16, "an init_mac wrong in any one octet is dropped");
        CHECK(sn_handle_init(&d, init, SN_INIT_LEN, src, port, 8000, retry) == SN_RETRY_LEN,
              "the same INIT with the right init_mac is answered (control)");
    }

    /* ── so are the cookie and the client_tag ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        retry_for(&d, nonce, port, 8000, retry);
        uint8_t fin[SN_FINISH_LEN];
        int dropped = 0;
        for (int i = 0; i < 16; i++) {
            uint8_t other[SN_RETRY_LEN]; memcpy(other, retry, sizeof other);
            other[18 + i] ^= 0x01; /* the cookie, which the client echoes */
            ch_finish_from(PSK, DEVICE_ID, nonce, other, ec_pub, fin); /* its client_tag is valid for that cookie */
            dropped += sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0;
        }
        CHECK(dropped == 16, "a cookie wrong in any one octet (with a client_tag valid for it) is dropped");
        client_finish(nonce, ec_priv, retry, fin, NULL);
        dropped = 0;
        for (int i = 0; i < 16; i++) {
            fin[98 + i] ^= 0x01;
            dropped += sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0;
            fin[98 + i] ^= 0x01;
        }
        CHECK(dropped == 16, "a client_tag wrong in any one octet is dropped");
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN,
              "the FINISH with the right cookie and client_tag is admitted (control)");
    }

    /* ── authentication comes before the ephemeral key (transport 9.2) ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        d.rand_fill = counting_rand;
        retry_for(&d, nonce, port, 8000, retry);
        uint8_t fin[SN_FINISH_LEN]; client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(memcmp(fin + 58, d.admission_epoch, 8) == 0, "wrong client_tag: at the live epoch");
        int calls = g_fill_calls, dropped = 0;
        for (int i = 0; i < 16; i++) {
            fin[98 + i] ^= 0x01;
            dropped += sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0;
            fin[98 + i] ^= 0x01;
        }
        CHECK(dropped == 16 && g_fill_calls == calls, "a FINISH with a wrong client_tag draws no ephemeral key");
        calls = g_fill_calls;
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN &&
              g_fill_calls == calls + 1, "the same one with the right client_tag draws it (control)");
    }

    /* ── a device whose init failed answers nothing, not even to a peer that
     *    knows the all-zero keys it was left with ── */
    {
        sn_device d; memset(&d, 0, sizeof d);
        uint8_t zero[32]; memset(zero, 0, 32);
        uint8_t cs[32]; memset(cs, 0x22, 32);
        uint8_t ae[8] = {0,1,2,3,4,5,6,7};
        CHECK(sn_device_init_kdev(&d, zero, DEVICE_ID, cs, ae, NULL, 0, 8000) == -1 && d.init_failed,
              "an all-zero k_dev fails the init");
        d.rand_fill = fixed_rand; /* the init returned before it was set */
        uint8_t zero_id[8]; memset(zero_id, 0, 8); /* the rest of what the device was left with */
        uint8_t zero_secret[32]; memset(zero_secret, 0, 32);
        uint8_t zero_ae[8]; memset(zero_ae, 0, 8);
        uint8_t init[SN_INIT_LEN], mac[16];
        sn_init_mac(zero, nonce, zero_id, mac);
        sn_encode_init(nonce, zero_id, mac, init);
        CHECK(sn_handle_init(&d, init, SN_INIT_LEN, src, port, 8000, retry) == 0,
              "a failed-init device does not answer an INIT built from its zero keys");
        int init_failed = d.init_failed;
        d.init_failed = 0;
        CHECK(sn_handle_init(&d, init, SN_INIT_LEN, src, port, 8000, retry) == SN_RETRY_LEN,
              "the same INIT is answered without init_failed (control)");
        d.init_failed = init_failed;
        uint32_t ep = 8000 / SN_COOKIE_EPOCH_MS;
        uint8_t epb[4] = {(uint8_t)(ep >> 24), (uint8_t)(ep >> 16), (uint8_t)(ep >> 8), (uint8_t)ep};
        uint8_t epoch_tag[8], tuple[18], cookie[16];
        sn_epoch_tag(zero_secret, epb, epoch_tag);
        sn_canonical_source(src, port, tuple);
        sn_cookie(zero_secret, epoch_tag, tuple, nonce, cookie);
        uint8_t fin[SN_FINISH_LEN];
        ch_finish_keyed(zero, zero_id, nonce, epoch_tag, cookie, zero_ae, ec_pub, fin);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0,
              "a failed-init device does not admit a FINISH built from its zero keys");
        CHECK(!d.pending[0].used, "and holds no pending record");
        d.init_failed = 0;
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN,
              "the same FINISH is admitted without init_failed (control)");
    }

    /* ── a device initialised in epoch 0 caches its epoch tag at once ── */
    {
        sn_device d; sn_prefix l[1]; make_device_at(&d, l, 100);
        CHECK(d.have_epoch == 1 && d.cookie_epoch == 0, "init in epoch 0 leaves a cached epoch tag");
    }

    /* ── a cookie issued in epoch 0 is good in epoch 1 (§4.4) ── */
    {
        sn_device d; sn_prefix l[1]; make_device_at(&d, l, 100);
        retry_for(&d, nonce, port, SN_COOKIE_EPOCH_MS - 100, retry);
        uint8_t fin[SN_FINISH_LEN]; client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, SN_COOKIE_EPOCH_MS + 100, admit) == SN_ADMIT_LEN,
              "a cookie from epoch 0 is accepted in epoch 1");
    }

    /* ── admission_epoch stays below 2^56: at 2^56-1 a FINISH is refused and changes nothing ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        uint8_t top[8] = {0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
        memcpy(d.admission_epoch, top, 8);
        retry_for(&d, nonce, port, 8000, retry);
        uint8_t fin[SN_FINISH_LEN]; client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0,
              "FINISH at admission_epoch 2^56-1 is refused (range exhausted)");
        CHECK(memcmp(d.admission_epoch, top, 8) == 0 && !d.pending[0].used,
              "and leaves the epoch and the slots untouched");
    }
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        uint8_t below[8] = {0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE};
        memcpy(d.admission_epoch, below, 8);
        retry_for(&d, nonce, port, 8000, retry);
        uint8_t fin[SN_FINISH_LEN]; client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN,
              "FINISH at admission_epoch 2^56-2 is admitted (control)");
        uint8_t next_nonce[24]; memset(next_nonce, 0xAC, 24);
        retry_for(&d, next_nonce, port, 8000, retry);
        client_finish(next_nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == 0,
              "and the next one, at 2^56-1, is refused");
    }

    /* ── the verbatim resend is for a byte-identical FINISH and an unexpired
     *    record; a spent admission_epoch costs no ephemeral key ── */
    {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        d.rand_fill = counting_rand;
        retry_for(&d, nonce, port, 8000, retry);
        uint8_t fin[SN_FINISH_LEN]; client_finish(nonce, ec_priv, retry, fin, NULL);
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000, admit) == SN_ADMIT_LEN,
              "a FINISH is admitted, for its resends");
        CHECK(memcmp(fin + 58, d.admission_epoch, 8) != 0 && memcmp(fin + 58, d.admission_epoch, 7) == 0,
              "its spent epoch differs from the live one in the last octet only");
        uint8_t again[SN_ADMIT_LEN];
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8100, again) == SN_ADMIT_LEN,
              "a byte-identical FINISH is answered while the record is unexpired (control)");
        static const struct { size_t at; const char *what; } altered[] = {
            { 10,      "a FINISH differing in client_nonce is not answered from the cache" },
            { 34,      "nor one differing in epoch_tag" },
            { 42,      "nor one differing in the cookie" },
            { 58,      "nor one differing in admission_epoch" },
            { 66 + 4,  "nor one differing in e_c" },
            { 98,      "nor one differing in the first octet of client_tag" },
            { 98 + 15, "nor one differing in the last octet of client_tag" },
        };
        for (size_t i = 0; i < sizeof altered / sizeof altered[0]; i++) {
            uint8_t other[SN_FINISH_LEN]; memcpy(other, fin, sizeof other);
            other[altered[i].at] ^= 0x01;
            CHECK(sn_handle_finish(&d, other, SN_FINISH_LEN, src, port, 8100, again) == 0, altered[i].what);
        }
        int calls = g_fill_calls;
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000 + SN_PENDING_TTL_MS, again) == 0,
              "no resend at exactly the expiry instant");
        CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, port, 8000 + SN_PENDING_TTL_MS + 100, again) == 0,
              "no resend after the expiry");
        CHECK(g_fill_calls == calls,
              "a FINISH with a spent admission_epoch draws no ephemeral key (no X25519 for a replay)");
    }

    /* ── of two FINISHes for one admission_epoch, one handled while the other
     *    computes its ephemeral key, the guarded commit (step 7) admits one ──
     *    (with one slot there is never a second record to count) */
    if (SN_PENDING_SLOTS >= 2) {
        sn_device d; sn_prefix l[1]; make_device(&d, l);
        uint8_t other_nonce[24]; memset(other_nonce, 0xCD, 24);
        uint8_t other_retry[SN_RETRY_LEN];
        retry_for(&d, nonce, 5000, 8000, retry);
        retry_for(&d, other_nonce, 5001, 8000, other_retry);
        uint8_t fin[SN_FINISH_LEN];
        client_finish(nonce, ec_priv, retry, fin, NULL);
        client_finish(other_nonce, ec_priv, other_retry, g_other_fin, NULL);
        g_other_dev = &d; g_other_port = 5001; g_other_now = 8000; g_other_len = 0;
        d.rand_fill = other_finish_rand;
        size_t outer = sn_handle_finish(&d, fin, SN_FINISH_LEN, src, 5000, 8000, admit);
        int used = 0;
        for (int i = 0; i < SN_PENDING_SLOTS; i++) used += d.pending[i].used;
        CHECK(g_other_len == SN_ADMIT_LEN, "the FINISH that landed first is admitted");
        CHECK(outer == 0, "the other, computed against the same epoch, is refused at the guarded commit");
        CHECK(used == 1, "exactly one pending record exists");
    }
}

/* Across the 32-bit clock's wrap, the record that expires first is the one
 * evicted. With one slot there is no choice to make. */
static void eviction_at_wrap_case(void) {
    if (SN_PENDING_SLOTS < 2) return;
    const uint64_t now = 0x1FFFFFE00ull; /* 512 ms before the wrap */
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    sn_device d; sn_prefix l[1]; make_device_at(&d, l, now);
    uint8_t nonce[24], retry[SN_RETRY_LEN], fin[SN_FINISH_LEN], admit[SN_ADMIT_LEN];
    uint8_t ec_priv[32]; memset(ec_priv, 7, 32);
    int filled = 0;
    for (int i = 0; i < SN_PENDING_SLOTS; i++) {
        memset(nonce, 0x40 + i, 24);
        retry_for(&d, nonce, (uint16_t)(6000 + i), now, retry);
        client_finish(nonce, ec_priv, retry, fin, NULL);
        filled += sn_handle_finish(&d, fin, SN_FINISH_LEN, src, (uint16_t)(6000 + i), now, admit) == SN_ADMIT_LEN;
    }
    CHECK(filled == SN_PENDING_SLOTS, "wrap: every slot held");
    for (int i = 0; i < SN_PENDING_SLOTS; i++) d.pending[i].expiry = 0x10u + (uint32_t)i; /* after the wrap */
    d.pending[1].expiry = 0xFFFFFFF0u; /* before it: the oldest */
    memset(nonce, 0x77, 24);
    retry_for(&d, nonce, 7000, now, retry);
    client_finish(nonce, ec_priv, retry, fin, NULL);
    CHECK(sn_handle_finish(&d, fin, SN_FINISH_LEN, src, 7000, now, admit) == SN_ADMIT_LEN,
          "wrap: one more source is admitted");
    CHECK(find_tuple(&d, 7000) == 1, "wrap: the record that expires first is the one evicted");
}

int main(void) {
    if (sodium_init() < 0) { printf("sodium_init failed\n"); return 1; }
    sn_device dev; sn_prefix local[1];
    uint8_t nonce[24]; memset(nonce, 0xAB, 24);
    uint8_t src[16]; v4mapped(src, 192,168,4,2);
    uint16_t port = 5000;

    /* ── full admission + client/device key agreement ── */
    make_device(&dev, local);
    uint8_t init[SN_INIT_LEN]; make_init(&dev, nonce, init);
    uint8_t retry[SN_RETRY_LEN]; sn_handle_init(&dev, init, SN_INIT_LEN, src, port, 8000, retry);
    uint8_t ec_priv[32]; memset(ec_priv, 0x07, 32);
    uint8_t fin[SN_FINISH_LEN], ec_pub[32];
    client_finish(nonce, ec_priv, retry, fin, ec_pub);
    uint8_t admit[SN_ADMIT_LEN];
    size_t n = sn_handle_finish(&dev, fin, SN_FINISH_LEN, src, port, 8000, admit);
    CHECK(n == SN_ADMIT_LEN, "valid FINISH produces ADMIT");

    /* ADMIT admission_epoch is the presented value (retry's) */
    CHECK(memcmp(admit + 10, retry + 34, 8) == 0, "ADMIT admission_epoch is presented value");

    /* client re-derives and checks admit_pre / admit_tag / keys */
    const uint8_t *es = admit + 18;
    uint8_t context[65];
    sn_context(nonce, retry+10, retry+18, retry+34, DEVICE_ID, context);
    uint8_t context2[129]; sn_context2(context, ec_pub, es, context2);
    uint8_t k_dev[32], k_req[32], k_resp[32];
    sn_derive_kdev(PSK, DEVICE_ID, k_dev); sn_derive_static(k_dev, k_req, k_resp);
    uint8_t want_pre[16]; sn_admit_pre(k_resp, context2, want_pre);
    CHECK(memcmp(want_pre, admit + 50, 16) == 0, "admit_pre verifies at client");
    uint8_t dh[32]; int rc = sn_dh(ec_priv, es, dh);
    CHECK(rc == 0, "client DH ok");
    uint8_t master[32]; sn_master(context2, k_dev, dh, master);
    uint8_t want_atag[16]; sn_admit_tag(master, want_atag);
    CHECK(memcmp(want_atag, admit + 66, 16) == 0, "admit_tag verifies at client");
    uint8_t ck_c2s[32], ck_s2c[32], ck_kc[32], ck_ks[32];
    sn_session_keys(master, ck_c2s, ck_s2c, ck_kc, ck_ks);
    int slot = find_tuple(&dev, port);
    CHECK(slot >= 0, "pending record installed");
    CHECK(memcmp(ck_c2s, dev.pending[slot].k_c2s, 32) == 0 &&
          memcmp(ck_ks, dev.pending[slot].k_kcp_s2c, 32) == 0,
          "client and device agree on session keys");
    CHECK(memcmp(dev.admission_epoch, retry + 34, 8) != 0, "admission_epoch advanced");

    /* ── verbatim resend: same ADMIT, no epoch advance ── */
    uint8_t ae_after[8]; memcpy(ae_after, dev.admission_epoch, 8);
    uint8_t admit2[SN_ADMIT_LEN];
    size_t n2 = sn_handle_finish(&dev, fin, SN_FINISH_LEN, src, port, 8100, admit2);
    CHECK(n2 == SN_ADMIT_LEN && memcmp(admit, admit2, SN_ADMIT_LEN) == 0, "verbatim resend");
    CHECK(memcmp(dev.admission_epoch, ae_after, 8) == 0, "resend does not advance epoch");

    /* ── replay from a different tuple → cookie mismatch → drop ── */
    {
        sn_device d2; sn_prefix l2[1]; make_device(&d2, l2);
        uint8_t r2[SN_RETRY_LEN], i2[SN_INIT_LEN]; make_init(&d2, nonce, i2);
        sn_handle_init(&d2, i2, SN_INIT_LEN, src, port, 8000, r2);
        uint8_t f2[SN_FINISH_LEN]; client_finish(nonce, ec_priv, r2, f2, NULL);
        uint8_t elsewhere[16]; v4mapped(elsewhere, 192,168,4,9);
        uint8_t a2[SN_ADMIT_LEN];
        CHECK(sn_handle_finish(&d2, f2, SN_FINISH_LEN, elsewhere, port, 8000, a2) == 0,
              "replay from other tuple dropped");
    }

    /* ── bad client_tag → drop, no state ── */
    {
        sn_device d3; sn_prefix l3[1]; make_device(&d3, l3);
        uint8_t r3[SN_RETRY_LEN], i3[SN_INIT_LEN]; make_init(&d3, nonce, i3);
        sn_handle_init(&d3, i3, SN_INIT_LEN, src, port, 8000, r3);
        uint8_t f3[SN_FINISH_LEN]; client_finish(nonce, ec_priv, r3, f3, NULL);
        f3[98] ^= 0xFF;
        uint8_t ae_before[8]; memcpy(ae_before, d3.admission_epoch, 8);
        uint8_t a3[SN_ADMIT_LEN];
        CHECK(sn_handle_finish(&d3, f3, SN_FINISH_LEN, src, port, 8000, a3) == 0, "bad client_tag dropped");
        CHECK(memcmp(d3.admission_epoch, ae_before, 8) == 0, "bad client_tag: no epoch change");
    }

    /* ── all-zero DH: e_c a low-order (all-zero) point → drop ── */
    {
        sn_device d4; sn_prefix l4[1]; make_device(&d4, l4);
        uint8_t r4[SN_RETRY_LEN], i4[SN_INIT_LEN]; make_init(&d4, nonce, i4);
        sn_handle_init(&d4, i4, SN_INIT_LEN, src, port, 8000, r4);
        /* A raw e_c no keypair can produce, which is why ch_finish_from takes
         * the point rather than a private key. */
        uint8_t low[32]; memset(low, 0, 32);
        uint8_t flow[SN_FINISH_LEN];
        ch_finish_from(PSK, DEVICE_ID, nonce, r4, low, flow);
        uint8_t a4[SN_ADMIT_LEN];
        CHECK(sn_handle_finish(&d4, flow, SN_FINISH_LEN, src, port, 8000, a4) == 0, "all-zero DH dropped");
    }

    /* ── §4.3 in sn_handle_finish: a rejected source drops even with a cookie
     *    that is valid for it (obtained with the check off) ── */
    {
        sn_device d6; sn_prefix l6[1]; make_device(&d6, l6);
        uint8_t bcast[16]; v4mapped(bcast, 192,168,4,255);
        sn_device_set_source_check(&d6, 0);
        uint8_t r6[SN_RETRY_LEN], i6[SN_INIT_LEN]; make_init(&d6, nonce, i6);
        CHECK(sn_handle_init(&d6, i6, SN_INIT_LEN, bcast, port, 8000, r6) == SN_RETRY_LEN,
              "check off: RETRY to the broadcast source");
        sn_device_set_source_check(&d6, 1);
        uint8_t f6[SN_FINISH_LEN]; client_finish(nonce, ec_priv, r6, f6, NULL);
        uint8_t a6[SN_ADMIT_LEN];
        uint8_t ae_before[8]; memcpy(ae_before, d6.admission_epoch, 8);
        CHECK(sn_handle_finish(&d6, f6, SN_FINISH_LEN, bcast, port, 8000, a6) == 0,
              "FINISH from subnet broadcast dropped");
        CHECK(memcmp(d6.admission_epoch, ae_before, 8) == 0 &&
              !d6.pending[0].used && !d6.pending[1].used,
              "rejected-source FINISH: no state");
        sn_device_set_source_check(&d6, 0);
        CHECK(sn_handle_finish(&d6, f6, SN_FINISH_LEN, bcast, port, 8000, a6) == SN_ADMIT_LEN,
              "same FINISH admitted with the check off (the drop was the source)");
    }

    /* ── records of one millisecond: the one installed first is evicted ── */
    for (int wrap = 0; wrap < 2 && SN_PENDING_SLOTS >= 2; wrap++) {
        sn_device d7; sn_prefix l7[1]; make_device(&d7, l7);
        uint8_t a[SN_ADMIT_LEN];
        if (wrap) d7.gen_ctr = UINT32_MAX - 1; /* generations wrap among them */
        int filled = 0;
        for (int i = 0; i < SN_PENDING_SLOTS; i++)
            filled += admit_from(&d7, (uint16_t)(5000 + i), (uint8_t)(0x07 + i), 8000, a) == SN_ADMIT_LEN;
        CHECK(filled == SN_PENDING_SLOTS, "same ms: every slot held");
        /* :5000, in the lowest slot, is replaced: now the newest. */
        CHECK(admit_from(&d7, 5000, 0x40, 8000, a) == SN_ADMIT_LEN, "same ms: re-admit :5000");
        CHECK(admit_from(&d7, 6000, 0x41, 8000, a) == SN_ADMIT_LEN, "same ms: one more source");
        CHECK(find_tuple(&d7, 5001) < 0 && find_tuple(&d7, 5000) >= 0 && find_tuple(&d7, 6000) >= 0,
              "same ms: :5001, the first installed, is evicted");
        /* A lower expiry goes first whatever the generations say. */
        d7.pending[find_tuple(&d7, 6000)].expiry--;
        CHECK(admit_from(&d7, 6001, 0x42, 8000, a) == SN_ADMIT_LEN && find_tuple(&d7, 6000) < 0 &&
              find_tuple(&d7, 5000) >= 0, "same ms: an earlier expiry is evicted before it");
        /* The order is the installs', not the slots': the rest go in turn. */
        int in_turn = 1;
        for (int i = 2; i < SN_PENDING_SLOTS; i++) {
            in_turn = in_turn && admit_from(&d7, (uint16_t)(7000 + i), (uint8_t)(0x50 + i), 8000, a) == SN_ADMIT_LEN &&
                      find_tuple(&d7, (uint16_t)(5000 + i)) < 0;
        }
        CHECK(in_turn && find_tuple(&d7, 5000) >= 0, "same ms: and the others in the order installed");
        CHECK(admit_from(&d7, 8000, 0x60, 8000, a) == SN_ADMIT_LEN && find_tuple(&d7, 5000) < 0 &&
              find_tuple(&d7, 6001) >= 0, "same ms: then :5000, from the lowest slot");
        d7.pending[find_tuple(&d7, 8000)].expiry--;
        CHECK(admit_from(&d7, 8001, 0x61, 8000, a) == SN_ADMIT_LEN && find_tuple(&d7, 8000) < 0 &&
              find_tuple(&d7, 6001) >= 0, "same ms: an earlier expiry outweighs a lower generation");
    }

    /* ── replace + oldest-slot eviction ── */
    {
        sn_device d5; sn_prefix l5[1]; make_device(&d5, l5);
        uint8_t a[SN_ADMIT_LEN];
        /* Fill every pending slot, oldest first: ports 5000 .. 5000 + N - 1. */
        int filled = 0;
        for (int i = 0; i < SN_PENDING_SLOTS; i++)
            filled += admit_from(&d5, (uint16_t)(5000 + i), (uint8_t)(0x07 + i), 8000 + i, a) == SN_ADMIT_LEN;
        CHECK(filled == SN_PENDING_SLOTS, "admit one source per pending slot");
        uint32_t g0 = d5.pending[find_tuple(&d5, 5000)].generation;
        CHECK(admit_from(&d5, 5000, 0x40, 8000 + SN_PENDING_SLOTS, a) == SN_ADMIT_LEN, "re-admit :5000");
        CHECK(d5.pending[find_tuple(&d5, 5000)].generation != g0, "replace advances generation");
        int used = 0;
        for (int i = 0; i < SN_PENDING_SLOTS; i++) if (d5.pending[i].used) used++;
        CHECK(used == SN_PENDING_SLOTS, "still every slot used after replace");
        /* :5000 is now the newest, so :5001 is the oldest. */
        uint16_t extra = (uint16_t)(5000 + SN_PENDING_SLOTS);
        CHECK(admit_from(&d5, extra, 0x41, 8001 + SN_PENDING_SLOTS, a) == SN_ADMIT_LEN,
              "admit one more source (evicts oldest)");
        CHECK(find_tuple(&d5, 5001) < 0, "oldest :5001 evicted");
        CHECK(find_tuple(&d5, extra) >= 0, "the new source is installed");
    }

    eviction_at_wrap_case();
    admission_check_cases();
    if (failures) { printf("%d FAILURE(S)\n", failures); return 1; }
    printf("all FINISH §6.2/§6.3 cases pass\n");
    return 0;
}
