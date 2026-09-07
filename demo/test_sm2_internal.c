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
#include <stdlib.h>
#include <errno.h>
#include <stdbool.h>

#include "crypt_errno.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"

#include "demo_tests.h"
#include "sdfp.h"
#include "sdfp_errno.h"

static int SM2_SetPassFromEnv(CRYPT_EAL_PkeyCtx *ctx, const char *name)
{
    const char *password = getenv("SDF_ECC_KEY_PASS");
    if (password == NULL || password[0] == '\0') {
        printf("%s SDF_ECC_KEY_PASS is required\n", name);
        return -1;
    }

    int32_t ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_PASS, (void *)password, (uint32_t)strlen(password));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetPassword error, ret=%08x\n", name, ret);
        return -1;
    }
    return 0;
}

static int SM2_GetEccKeyIndex(uint32_t *keyIndex)
{
    const char *env = getenv("SDF_ECC_KEY_INDEX");
    if (env == NULL || env[0] == '\0') {
        printf("[sm2_internal] SDF_ECC_KEY_INDEX is required\n");
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long value = strtoul(env, &end, 0);
    if (errno != 0 || end == env || *end != '\0' || value == 0 || value > UINT32_MAX) {
        printf("[sm2_internal] invalid SDF_ECC_KEY_INDEX=%s\n", env);
        return -1;
    }
    *keyIndex = (uint32_t)value;
    return 0;
}

static int SM2_ClearPass(CRYPT_EAL_PkeyCtx *ctx, const char *name)
{
    int32_t ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_PASS, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        printf("%s ClearPassword error, ret=%08x\n", name, ret);
        return -1;
    }
    return 0;
}

static int SM2_Internal_Sign_WithUsage(bool setByCmd, uint32_t keyIndex, uint32_t keyUsage,
    uint8_t *msg, uint32_t msglen, uint8_t *sign, uint32_t *signlen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalSign NewCtx error\n");
        return -1;
    }

    int32_t ret;
    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalSign SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalSign SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    if (setByCmd && SM2_SetPassFromEnv(ctx, "InternalSign") != 0) {
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    char *userId = "1234567812345678";
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalSign SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("InternalSign error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Internal_Sign(bool setByCmd, uint32_t keyIndex,
    uint8_t *msg, uint32_t msglen, uint8_t *sign, uint32_t *signlen)
{
    return SM2_Internal_Sign_WithUsage(setByCmd, keyIndex, KEY_USAGE_SIGN, msg, msglen, sign, signlen);
}

static int SM2_Internal_Verify_WithUsage(bool setByCmd, uint32_t keyIndex, uint32_t keyUsage,
    uint8_t *msg, uint32_t msglen, uint8_t *sign, uint32_t signlen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalVerify NewCtx error\n");
        return -1;
    }

    int32_t ret;
    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalVerify SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalVerify SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    char *userId = "1234567812345678";
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalVerify SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("InternalVerify error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Internal_Verify(bool setByCmd, uint32_t keyIndex,
    uint8_t *msg, uint32_t msglen, uint8_t *sign, uint32_t signlen)
{
    return SM2_Internal_Verify_WithUsage(setByCmd, keyIndex, KEY_USAGE_SIGN, msg, msglen, sign, signlen);
}

static int SM2_Internal_GetPub(bool setByCmd, uint32_t keyIndex, uint32_t keyUsage,
    uint8_t *pubkey, uint32_t *publen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalGetPub NewCtx error\n");
        return -1;
    }

    int32_t ret;
    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalGetPub SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalGetPub SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, *publen } };
    ret = CRYPT_EAL_PkeyGetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("InternalGetPub error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    *publen = pub.key.eccPub.len;

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Builtin_Verify(uint8_t *pubkey, uint32_t publen,
    uint8_t *msg, uint32_t msglen, uint8_t *sign, uint32_t signlen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    if (ctx == NULL) {
        printf("BuiltinVerify NewCtx error\n");
        return -1;
    }

    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, publen } };
    int32_t ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("BuiltinVerify SetPub error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    char *userId = "1234567812345678";
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("BuiltinVerify SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SM3, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("BuiltinVerify error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Internal_Sign_Without_Pass_Should_Fail(bool setByCmd, uint32_t keyIndex,
    uint8_t *msg, uint32_t msglen)
{
    uint8_t sign[128] = {0};
    uint32_t signlen = sizeof(sign);
    char *userId = "1234567812345678";
    uint32_t keyUsage = KEY_USAGE_SIGN;
    int32_t ret;

    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_SIGN_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalSignNoPass NewCtx error\n");
        return -1;
    }

    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalSignNoPass SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalSignNoPass SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalSignNoPass SetUserId error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    if (SM2_ClearPass(ctx, "InternalSignNoPass") != 0) {
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SM3, msg, msglen, sign, &signlen);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    if (ret != SDFP_ERR_MISSING_KEY_PASS) {
        printf("InternalSignNoPass unexpected ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int SM2_SetExchangeBase(CRYPT_EAL_PkeyCtx *ctx, bool setByCmd, uint32_t keyIndex,
    int32_t server, const char *name)
{
    uint32_t keyUsage = KEY_USAGE_EXCH;
    char *userId = "1234567812345678";
    int32_t ret;

    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("%s SetKeyIndex error, ret=%08x\n", name, ret);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetKeyUsage error, ret=%08x\n", name, ret);
        return -1;
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_SERVER, &server, sizeof(server));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetServer error, ret=%08x\n", name, ret);
        return -1;
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetUserId error, ret=%08x\n", name, ret);
        return -1;
    }

    return 0;
}

static int SM2_SetFakeExchangePeer(CRYPT_EAL_PkeyCtx *ctx, const char *name)
{
    uint8_t point[65] = {0};
    char *userId = "1234567812345678";
    point[0] = 0x04;
    for (uint32_t i = 1; i < sizeof(point); i++) {
        point[i] = (uint8_t)i;
    }

    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { point, sizeof(point) } };
    int32_t ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetPub error, ret=%08x\n", name, ret);
        return -1;
    }
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_EXCH_SET_TMP_PUBKEY, point, sizeof(point));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetTmpPubKey error, ret=%08x\n", name, ret);
        return -1;
    }
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_SM2_USER_ID, userId, strlen(userId));
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetUserId error, ret=%08x\n", name, ret);
        return -1;
    }
    return 0;
}

static int SM2_Internal_Exchange_Sponsor_Without_Pass_Should_Fail(bool setByCmd, uint32_t keyIndex)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_EXCH_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalExchangeSponsorNoPass NewCtx error\n");
        return -1;
    }

    if (SM2_SetExchangeBase(ctx, setByCmd, keyIndex, 1, "InternalExchangeSponsorNoPass") != 0 ||
        SM2_ClearPass(ctx, "InternalExchangeSponsorNoPass") != 0) {
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    int32_t ret = CRYPT_EAL_PkeyGen(ctx);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    if (ret != SDFP_ERR_MISSING_KEY_PASS) {
        printf("InternalExchangeSponsorNoPass unexpected ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int SM2_Internal_Exchange_Responder_Without_Pass_Should_Fail(bool setByCmd, uint32_t keyIndex)
{
    CRYPT_EAL_PkeyCtx *self = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_EXCH_OPERATE, "provider=SDFProv");
    CRYPT_EAL_PkeyCtx *peer = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2,
        CRYPT_EAL_PKEY_EXCH_OPERATE, "provider=SDFProv");
    if (self == NULL || peer == NULL) {
        printf("InternalExchangeResponderNoPass NewCtx error\n");
        CRYPT_EAL_PkeyFreeCtx(self);
        CRYPT_EAL_PkeyFreeCtx(peer);
        return -1;
    }

    if (SM2_SetExchangeBase(self, setByCmd, keyIndex, 0, "InternalExchangeResponderNoPass") != 0 ||
        SM2_ClearPass(self, "InternalExchangeResponderNoPass") != 0 ||
        SM2_SetFakeExchangePeer(peer, "InternalExchangeResponderNoPass") != 0) {
        CRYPT_EAL_PkeyFreeCtx(self);
        CRYPT_EAL_PkeyFreeCtx(peer);
        return -1;
    }

    uint8_t out[sizeof(void *)] = {0};
    uint32_t outLen = sizeof(out);
    int32_t ret = CRYPT_EAL_PkeyComputeShareKey(self, peer, out, &outLen);
    CRYPT_EAL_PkeyFreeCtx(self);
    CRYPT_EAL_PkeyFreeCtx(peer);
    if (ret != SDFP_ERR_MISSING_KEY_PASS) {
        printf("InternalExchangeResponderNoPass unexpected ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int test_sm2_exchange_internal_access_control_impl(bool setByCmd)
{
    uint32_t keyIndex = 0;

    printf("\n===== SM2 Exchange Internal Access Control Test =====\n");

    if (setByCmd && SM2_GetEccKeyIndex(&keyIndex) != 0) {
        return -1;
    }

    if (SM2_Internal_Exchange_Sponsor_Without_Pass_Should_Fail(setByCmd, keyIndex) != 0) {
        printf("[sm2_internal] Exchange sponsor missing password check failed\n");
        return -1;
    }
    if (SM2_Internal_Exchange_Responder_Without_Pass_Should_Fail(setByCmd, keyIndex) != 0) {
        printf("[sm2_internal] Exchange responder missing password check failed\n");
        return -1;
    }

    printf("[sm2_internal] Exchange missing password rejected ok\n");
    return 0;
}

int test_sm2_exchange_cmd_internal_access_control(void)
{
    return test_sm2_exchange_internal_access_control_impl(true);
}

int test_sm2_exchange_internal_access_control(void)
{
    return test_sm2_exchange_internal_access_control_impl(false);
}




static int test_sm2_sign_internal_cross_impl(bool setByCmd)
{
    uint8_t msg[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    uint8_t sign[128] = {0};
    uint32_t signlen;
    uint8_t pubkey[65] = {0};
    uint32_t publen;

    uint32_t keyIndex = 0;

    printf("\n===== SM2 Sign Internal Cross Test =====\n");

    if (setByCmd && SM2_GetEccKeyIndex(&keyIndex) != 0) {
        return -1;
    }

    printf("[sm2_internal] Test missing password is rejected\n");
    if (SM2_Internal_Sign_Without_Pass_Should_Fail(setByCmd, keyIndex, msg, sizeof(msg)) != 0) {
        printf("[sm2_internal] Missing password check failed\n");
        return -1;
    }
    printf("[sm2_internal] Missing password rejected ok\n");

    printf("[sm2_internal] Test Internal sign -> Internal verify (same key)\n");

    signlen = sizeof(sign);
    if (SM2_Internal_Sign(setByCmd, keyIndex, msg, sizeof(msg), sign, &signlen) != 0) {
        printf("[sm2_internal] InternalSign failed\n");
        return -1;
    }
    printf("[sm2_internal] Internal sign ok, signlen=%u\n", signlen);

    if (SM2_Internal_Verify(setByCmd, keyIndex, msg, sizeof(msg), sign, signlen) != 0) {
        printf("[sm2_internal] InternalVerify failed\n");
        return -1;
    }
    printf("[sm2_internal] Internal sign -> Internal verify ok\n");

    printf("[sm2_internal] Test Internal sign(KEY_USAGE_ENC) -> Builtin verify (sign public key)\n");

    publen = sizeof(pubkey);
    if (SM2_Internal_GetPub(setByCmd, keyIndex, KEY_USAGE_SIGN, pubkey, &publen) != 0) {
        printf("[sm2_internal] InternalGetPub failed\n");
        return -1;
    }

    signlen = sizeof(sign);
    if (SM2_Internal_Sign_WithUsage(setByCmd, keyIndex, KEY_USAGE_ENC, msg, sizeof(msg), sign, &signlen) != 0) {
        printf("[sm2_internal] InternalSign(KEY_USAGE_ENC) failed\n");
        return -1;
    }

    if (SM2_Builtin_Verify(pubkey, publen, msg, sizeof(msg), sign, signlen) != 0) {
        printf("[sm2_internal] BuiltinVerify failed\n");
        return -1;
    }
    printf("[sm2_internal] Internal sign(KEY_USAGE_ENC) -> Builtin verify ok\n");

    printf("[sm2_internal] Test Internal sign(KEY_USAGE_SIGN) -> Internal verify(KEY_USAGE_ENC)\n");

    signlen = sizeof(sign);
    if (SM2_Internal_Sign(setByCmd, keyIndex, msg, sizeof(msg), sign, &signlen) != 0) {
        printf("[sm2_internal] InternalSign failed\n");
        return -1;
    }

    if (SM2_Internal_Verify_WithUsage(setByCmd, keyIndex, KEY_USAGE_ENC, msg, sizeof(msg), sign, signlen) != 0) {
        printf("[sm2_internal] InternalVerify(KEY_USAGE_ENC) failed\n");
        return -1;
    }
    printf("[sm2_internal] Internal sign(KEY_USAGE_SIGN) -> Internal verify(KEY_USAGE_ENC) ok\n");

    return 0;
}

int test_sm2_sign_cmd_internal_cross(void)
{
    return test_sm2_sign_internal_cross_impl(true);
}

int test_sm2_sign_internal_cross(void)
{
    return test_sm2_sign_internal_cross_impl(false);
}
