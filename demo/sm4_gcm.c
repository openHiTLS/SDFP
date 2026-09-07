/*
 * Copyright (c) 2026 openHiTLS. All Rights Reserved.
 *
 * SDFP is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

/*
 * SM4-GCM cross-validation: provider <-> buildin.
 *
 * Correct AEAD flow:
 *   Encrypt (buildin):  CipherInit -> SET_TAGLEN -> SET_AAD -> Update -> GET_TAG
 *   Encrypt (provider): CipherInit -> SET_TAGLEN -> SET_AAD -> Update -> Final -> GET_TAG
 *   Decrypt: CipherInit -> SET_AAD -> SET_TAG -> Update -> Final
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "crypt_eal_implprovider.h"
#include "crypt_eal_provider.h"
#include "crypt_eal_cipher.h"
#include "crypt_errno.h"

#include "demo_tests.h"

#define SM4_GCM_TAG_LEN 16
#define SM4_GCM_LARGE_AAD_LEN 600

/**
 * SM4-GCM encrypt.
 * On return: out[0..ctLen-1] = ciphertext, tag[0..15] = auth tag.
 */
static int gcm_encrypt(int buildin,
                       const uint8_t *key, const uint8_t *iv,
                       const uint8_t *aad, uint32_t aadLen,
                       const uint8_t *in, uint32_t inLen,
                       uint8_t *out, uint32_t *ctLen,
                       uint8_t *tag)
{
    CRYPT_EAL_CipherCtx *ctx = buildin
        ? CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_GCM)
        : CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] Enc NewCtx error\n");
        return -1;
    }
    int ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Enc CipherInit error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    uint32_t tagLen = SM4_GCM_TAG_LEN;
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tagLen, sizeof(tagLen));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Enc SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, (void *)aad, aadLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Enc SET_AAD error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    uint32_t outLen = inLen; /* max ciphertext capacity */
    uint32_t updateLen = outLen;
    ret = CRYPT_EAL_CipherUpdate(ctx, in, inLen, out, &updateLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Enc Update error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    if (!buildin) {
        uint32_t finalLen = outLen - updateLen;
        ret = CRYPT_EAL_CipherFinal(ctx, out + updateLen, &finalLen);
        if (ret != CRYPT_SUCCESS) {
            printf("[sm4gcm] Enc Final error: 0x%x\n", ret);
            CRYPT_EAL_CipherFreeCtx(ctx);
            return -1;
        }
        updateLen += finalLen;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, SM4_GCM_TAG_LEN);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Enc GET_TAG error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    *ctLen = updateLen;
    CRYPT_EAL_CipherFreeCtx(ctx);
    return 0;
}

/**
 * SM4-GCM decrypt.
 * in/inLen = ciphertext (without tag). tag = expected auth tag.
 */
static int gcm_decrypt(int buildin,
                       const uint8_t *key, const uint8_t *iv,
                       const uint8_t *aad, uint32_t aadLen,
                       const uint8_t *in, uint32_t inLen,
                       const uint8_t *tag,
                       uint8_t *out, uint32_t *outLen)
{
    CRYPT_EAL_CipherCtx *ctx = buildin
        ? CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_SM4_GCM)
        : CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] Dec NewCtx error\n");
        return -1;
    }
    int ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, false);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Dec CipherInit error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, (void *)aad, aadLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Dec SET_AAD error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAG, (void *)tag, SM4_GCM_TAG_LEN);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Dec SET_TAG error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    uint32_t updateLen = *outLen;
    ret = CRYPT_EAL_CipherUpdate(ctx, in, inLen, out, &updateLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Dec Update error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    uint32_t finalLen = *outLen - updateLen;
    ret = CRYPT_EAL_CipherFinal(ctx, out + updateLen, &finalLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] Dec Final / tag verify error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);
    updateLen += finalLen;
    *outLen = updateLen;
    return 0;
}

static int expect_get_tag_fail(CRYPT_EAL_CipherCtx *ctx, const char *phase)
{
    uint8_t tag[SM4_GCM_TAG_LEN] = {0};
    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, sizeof(tag));
    if (ret == CRYPT_SUCCESS) {
        printf("[sm4gcm] GET_TAG unexpectedly succeeded %s\n", phase);
        return -1;
    }
    return 0;
}

static int expect_ctrl_fail(CRYPT_EAL_CipherCtx *ctx, int32_t cmd, void *val, uint32_t valLen, const char *name)
{
    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, cmd, val, valLen);
    if (ret == CRYPT_SUCCESS) {
        printf("[sm4gcm] %s unexpectedly succeeded\n", name);
        return -1;
    }
    return 0;
}

static int gcm_provider_tag_state_test(const uint8_t *key, const uint8_t *iv,
                                       const uint8_t *aad, uint32_t aadLen,
                                       const uint8_t *plain, uint32_t plainLen)
{
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag state NewCtx error\n");
        return -1;
    }

    uint8_t out[64] = {0};
    uint8_t tag[SM4_GCM_TAG_LEN] = {0};
    uint32_t outLen = sizeof(out);
    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    uint32_t tagLen = SM4_GCM_TAG_LEN;
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tagLen, sizeof(tagLen));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, (void *)aad, aadLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state SET_AAD error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherUpdate(ctx, plain, plainLen, out, &outLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state Update error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_get_tag_fail(ctx, "before Final") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    uint32_t finalLen = sizeof(out) - outLen;
    ret = CRYPT_EAL_CipherFinal(ctx, out + outLen, &finalLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state Final error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, sizeof(tag));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state GET_TAG after Final error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag state Reinit error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_get_tag_fail(ctx, "after reinit before Final") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_CipherFreeCtx(ctx);
    printf("[sm4gcm] tag state checks ok\n");
    return 0;
}

static int gcm_provider_tag_policy_test(const uint8_t *key, const uint8_t *iv,
                                        const uint8_t *aad, uint32_t aadLen,
                                        const uint8_t *plain, uint32_t plainLen)
{
    uint8_t out[64] = {0};
    uint8_t tag[SM4_GCM_TAG_LEN] = {0};
    uint8_t minTag[4] = {0};
    uint8_t tag104[13] = {0};
    uint8_t invalidTag[6] = {0};
    uint8_t tooLongTag[17] = {0};
    uint32_t minLen = sizeof(minTag);
    uint32_t tag104Len = sizeof(tag104);
    uint32_t invalidLen = sizeof(invalidTag);
    uint32_t tooLongLen = sizeof(tooLongTag);
    uint32_t outLen = sizeof(out);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag policy enc NewCtx error\n");
        return -1;
    }
    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy enc Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, (void *)aad, aadLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy zero-len SET_AAD error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherUpdate(ctx, plain, plainLen, out, &outLen);
    CRYPT_EAL_CipherFreeCtx(ctx);
    if (ret == CRYPT_SUCCESS) {
        printf("[sm4gcm] update without SET_TAGLEN unexpectedly succeeded\n");
        return -1;
    }

    ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag policy enc2 NewCtx error\n");
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy enc2 Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &minLen, sizeof(minLen));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] min SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tag104Len, sizeof(tag104Len));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] 104-bit SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_ctrl_fail(ctx, CRYPT_CTRL_SET_TAGLEN, &invalidLen, sizeof(invalidLen), "invalid SET_TAGLEN") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_ctrl_fail(ctx, CRYPT_CTRL_SET_TAGLEN, &tooLongLen, sizeof(tooLongLen), "overlong SET_TAGLEN") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);

    ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag policy enc3 NewCtx error\n");
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, true);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy enc3 Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    uint32_t tagLen = SM4_GCM_TAG_LEN;
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tagLen, sizeof(tagLen));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, (void *)aad, aadLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy SET_AAD error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherUpdate(ctx, plain, plainLen, out, &outLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy Update error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    uint32_t finalLen = sizeof(out) - outLen;
    ret = CRYPT_EAL_CipherFinal(ctx, out + outLen, &finalLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy Final error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, tag, sizeof(tag));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy full GET_TAG error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);

    ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag policy dec NewCtx error\n");
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, false);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy dec Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_ctrl_fail(ctx, CRYPT_CTRL_SET_TAG, minTag, 0, "zero SET_TAG") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    tagLen = SM4_GCM_TAG_LEN;
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAGLEN, &tagLen, sizeof(tagLen));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] dec SET_TAGLEN error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_ctrl_fail(ctx, CRYPT_CTRL_SET_TAG, tooLongTag, sizeof(tooLongTag), "overlong SET_TAG") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (expect_ctrl_fail(ctx, CRYPT_CTRL_SET_TAG, invalidTag, sizeof(invalidTag), "invalid SET_TAG") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAG, minTag, sizeof(minTag));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] min SET_TAG error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_TAG, tag104, sizeof(tag104));
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] 104-bit SET_TAG error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);

    ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4gcm] tag policy dec2 NewCtx error\n");
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(ctx, key, 16, iv, 12, false);
    if (ret != CRYPT_SUCCESS) {
        printf("[sm4gcm] tag policy dec2 Init error: 0x%x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    outLen = sizeof(out);
    ret = CRYPT_EAL_CipherFinal(ctx, out, &outLen);
    CRYPT_EAL_CipherFreeCtx(ctx);
    if (ret == CRYPT_SUCCESS) {
        printf("[sm4gcm] decrypt without SET_TAG unexpectedly succeeded\n");
        return -1;
    }

    printf("[sm4gcm] tag policy checks ok\n");
    return 0;
}

int test_sm4_gcm(void)
{
    static const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    static const uint8_t iv[12] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
    };
    static const uint8_t aad[] = "SDF-Provider GCM AAD";
    static const uint8_t plain[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    uint32_t aadLen = sizeof(aad) - 1;
    uint8_t largeAad[SM4_GCM_LARGE_AAD_LEN];
    uint8_t ct[64], pt[64], tag[SM4_GCM_TAG_LEN];
    uint32_t ctLen, ptLen;

    for (uint32_t i = 0; i < sizeof(largeAad); i++) {
        largeAad[i] = (uint8_t)(i ^ (i >> 3));
    }

    /* provider enc -> buildin dec */
    if (gcm_encrypt(0, key, iv, aad, aadLen,
                    plain, sizeof(plain), ct, &ctLen, tag) != 0) {
        return -1;
    }
    ptLen = sizeof(pt);
    if (gcm_decrypt(1, key, iv, aad, aadLen,
                    ct, ctLen, tag, pt, &ptLen) != 0) {
        return -1;
    }
    if (ptLen != sizeof(plain) || memcmp(pt, plain, sizeof(plain)) != 0) {
        printf("[sm4gcm] test1 mismatch\n");
        return -1;
    }
    printf("[sm4gcm] provider enc -> buildin dec ok\n");

    /* buildin enc -> provider dec */
    if (gcm_encrypt(1, key, iv, aad, aadLen,
                    plain, sizeof(plain), ct, &ctLen, tag) != 0) {
        return -1;
    }
    ptLen = sizeof(pt);
    if (gcm_decrypt(0, key, iv, aad, aadLen,
                    ct, ctLen, tag, pt, &ptLen) != 0) {
        return -1;
    }
    if (ptLen != sizeof(plain) || memcmp(pt, plain, sizeof(plain)) != 0) {
        printf("[sm4gcm] test2 mismatch\n");
        return -1;
    }
    printf("[sm4gcm] buildin enc -> provider dec ok\n");

    /* provider large AAD enc -> buildin dec */
    if (gcm_encrypt(0, key, iv, largeAad, sizeof(largeAad),
                    plain, sizeof(plain), ct, &ctLen, tag) != 0) {
        return -1;
    }
    ptLen = sizeof(pt);
    if (gcm_decrypt(1, key, iv, largeAad, sizeof(largeAad),
                    ct, ctLen, tag, pt, &ptLen) != 0) {
        return -1;
    }
    if (ptLen != sizeof(plain) || memcmp(pt, plain, sizeof(plain)) != 0) {
        printf("[sm4gcm] large aad test1 mismatch\n");
        return -1;
    }
    printf("[sm4gcm] provider large AAD enc -> buildin dec ok\n");

    /* buildin large AAD enc -> provider dec */
    if (gcm_encrypt(1, key, iv, largeAad, sizeof(largeAad),
                    plain, sizeof(plain), ct, &ctLen, tag) != 0) {
        return -1;
    }
    ptLen = sizeof(pt);
    if (gcm_decrypt(0, key, iv, largeAad, sizeof(largeAad),
                    ct, ctLen, tag, pt, &ptLen) != 0) {
        return -1;
    }
    if (ptLen != sizeof(plain) || memcmp(pt, plain, sizeof(plain)) != 0) {
        printf("[sm4gcm] large aad test2 mismatch\n");
        return -1;
    }
    printf("[sm4gcm] buildin large AAD enc -> provider dec ok\n");

    if (gcm_provider_tag_state_test(key, iv, aad, aadLen, plain, sizeof(plain)) != 0) {
        return -1;
    }
    if (gcm_provider_tag_policy_test(key, iv, aad, aadLen, plain, sizeof(plain)) != 0) {
        return -1;
    }

    return 0;
}
