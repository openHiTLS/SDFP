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

#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"

#include "demo_tests.h"

static int SM2_Sign(uint8_t *prvkey, uint32_t prvlen,
                    uint8_t *pubkey, uint32_t publen,
                    uint8_t *msg, uint32_t msglen,
                    uint8_t *sign, uint32_t *signlen, int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = buildin
        ? CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2)
        : CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                       "provider=SDFProv");
    if (ctx == NULL) {
        printf("Sign NewCtx error\n");
        return -1;
    }
    CRYPT_EAL_PkeyPrv prv = { .id = CRYPT_PKEY_SM2, .key.eccPrv = { prvkey, prvlen } };
    int32_t ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("SetPrv error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, publen } };
    ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("SetPub error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    char *userId = "1234567812345678";
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("Sign error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Verify(uint8_t *pubkey, uint32_t publen,
                      uint8_t *msg, uint32_t msglen,
                      uint8_t *sign, uint32_t signlen, int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = buildin
        ? CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2)
        : CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                       "provider=SDFProv");
    if (ctx == NULL) {
        printf("Verify NewCtx error\n");
        return -1;
    }
    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, publen } };
    int32_t ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("SetPub error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    char *userId = "1234567812345678";
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("Verify error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

int test_sm2_sign(void)
{
    uint8_t msg[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    uint8_t sign[128] = {0};
    uint32_t signlen;

    CRYPT_EAL_PkeyCtx *kp = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, 0,
                                                          "provider=SDFProv");
    if (kp == NULL) {
        printf("KeyGen NewCtx error\n");
        return -1;
    }
    int32_t ret = CRYPT_EAL_PkeyGen(kp);
    if (ret != CRYPT_SUCCESS) {
        printf("PkeyGen error, ret=%08x\n", ret);
        return -1;
    }

    uint8_t pubkey[65] = {0}, prvkey[32] = {0};
    uint32_t publen = 65, prvlen = 32;
    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, publen } };
    CRYPT_EAL_PkeyPrv prv = { .id = CRYPT_PKEY_SM2, .key.eccPrv = { prvkey, prvlen } };
    CRYPT_EAL_PkeyGetPub(kp, &pub);
    publen = pub.key.eccPub.len;
    CRYPT_EAL_PkeyGetPrv(kp, &prv);
    prvlen = prv.key.eccPrv.len;
    CRYPT_EAL_PkeyFreeCtx(kp);

    /* provider sign -> buildin verify */
    signlen = sizeof(sign);
    if (SM2_Sign(prvkey, prvlen, pubkey, publen, msg, sizeof(msg), sign, &signlen, 0) != 0) {
        return -1;
    }
    if (SM2_Verify(pubkey, publen, msg, sizeof(msg), sign, signlen, 1) != 0) {
        return -1;
    }
    printf("[sm2sign] provider sign -> buildin verify ok\n");

    /* buildin sign -> provider verify */
    signlen = sizeof(sign);
    if (SM2_Sign(prvkey, prvlen, pubkey, publen, msg, sizeof(msg), sign, &signlen, 1) != 0) {
        return -1;
    }
    if (SM2_Verify(pubkey, publen, msg, sizeof(msg), sign, signlen, 0) != 0) {
        return -1;
    }
    printf("[sm2sign] buildin sign -> provider verify ok\n");

    memset(prvkey, 0, sizeof(prvkey));
    return 0;
}
