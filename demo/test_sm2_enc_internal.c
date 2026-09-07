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
        printf("[sm2_enc_internal] SDF_ECC_KEY_INDEX is required\n");
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long value = strtoul(env, &end, 0);
    if (errno != 0 || end == env || *end != '\0' || value == 0 || value > UINT32_MAX) {
        printf("[sm2_enc_internal] invalid SDF_ECC_KEY_INDEX=%s\n", env);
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

static int SM2_Internal_Encrypt(bool setByCmd, uint32_t keyIndex, uint8_t *msg, uint32_t msglen,
    uint8_t *cipher, uint32_t *cipherlen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalEncrypt NewCtx error\n");
        return -1;
    }

    int32_t ret;
    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalEncrypt SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    uint32_t keyUsage = KEY_USAGE_ENC;
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalEncrypt SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyEncrypt(ctx, msg, msglen, cipher, cipherlen);
    if (ret != CRYPT_SUCCESS) {
        printf("InternalEncrypt error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Internal_Decrypt(bool setByCmd, uint32_t keyIndex, uint8_t *cipher, uint32_t cipherlen,
    uint8_t *plain, uint32_t *plainlen)
{
    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalDecrypt NewCtx error\n");
        return -1;
    }

    int32_t ret;
    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalDecrypt SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    uint32_t keyUsage = KEY_USAGE_ENC;
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalDecrypt SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    if (setByCmd && SM2_SetPassFromEnv(ctx, "InternalDecrypt") != 0) {
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyDecrypt(ctx, cipher, cipherlen, plain, plainlen);
    if (ret != CRYPT_SUCCESS) {
        printf("InternalDecrypt error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Internal_Decrypt_Without_Pass_Should_Fail(bool setByCmd, uint32_t keyIndex,
    uint8_t *cipher, uint32_t cipherlen)
{
    uint8_t plain[256] = {0};
    uint32_t plainlen = sizeof(plain);
    uint32_t keyUsage = KEY_USAGE_ENC;
    int32_t ret;

    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE,
                                                          "provider=SDFProv");
    if (ctx == NULL) {
        printf("InternalDecryptNoPass NewCtx error\n");
        return -1;
    }

    if (setByCmd) {
        ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_INDEX, &keyIndex, sizeof(keyIndex));
        if (ret != CRYPT_SUCCESS) {
            printf("InternalDecryptNoPass SetKeyIndex error, ret=%08x\n", ret);
            CRYPT_EAL_PkeyFreeCtx(ctx);
            return -1;
        }
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_KEY_USAGE, &keyUsage, sizeof(keyUsage));
    if (ret != CRYPT_SUCCESS) {
        printf("InternalDecryptNoPass SetKeyUsage error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    if (SM2_ClearPass(ctx, "InternalDecryptNoPass") != 0) {
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_PkeyDecrypt(ctx, cipher, cipherlen, plain, &plainlen);
    CRYPT_EAL_PkeyFreeCtx(ctx);
    if (ret != SDFP_ERR_MISSING_KEY_PASS) {
        printf("InternalDecryptNoPass unexpected ret=%08x\n", ret);
        return -1;
    }
    return 0;
}




static int test_sm2_encrypt_internal_cross_impl(bool setByCmd)
{
    uint8_t msg[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    uint8_t cipher[256] = {0};
    uint32_t cipherlen;
    uint8_t plain[256] = {0};
    uint32_t plainlen;

    uint32_t keyIndex = 0;

    printf("\n===== SM2 Encrypt Internal Cross Test =====\n");

    if (setByCmd && SM2_GetEccKeyIndex(&keyIndex) != 0) {
        return -1;
    }

    printf("[sm2_enc_internal] Test Internal encrypt -> Internal decrypt (same key)\n");

    cipherlen = sizeof(cipher);
    if (SM2_Internal_Encrypt(setByCmd, keyIndex, msg, sizeof(msg), cipher, &cipherlen) != 0) {
        printf("[sm2_enc_internal] InternalEncrypt failed\n");
        return -1;
    }
    printf("[sm2_enc_internal] Internal encrypt ok, cipherlen=%u\n", cipherlen);

    printf("[sm2_enc_internal] Test missing password is rejected\n");
    if (SM2_Internal_Decrypt_Without_Pass_Should_Fail(setByCmd, keyIndex, cipher, cipherlen) != 0) {
        printf("[sm2_enc_internal] Missing password check failed\n");
        return -1;
    }
    printf("[sm2_enc_internal] Missing password rejected ok\n");

    plainlen = sizeof(plain);
    if (SM2_Internal_Decrypt(setByCmd, keyIndex, cipher, cipherlen, plain, &plainlen) != 0) {
        printf("[sm2_enc_internal] InternalDecrypt failed\n");
        return -1;
    }

    if (plainlen != sizeof(msg) || memcmp(plain, msg, sizeof(msg)) != 0) {
        printf("[sm2_enc_internal] Data mismatch after InternalDecrypt\n");
        return -1;
    }
    printf("[sm2_enc_internal] Internal encrypt -> Internal decrypt ok\n");

    return 0;
}

int test_sm2_encrypt_cmd_internal_cross(void)
{
    return test_sm2_encrypt_internal_cross_impl(true);
}

int test_sm2_encrypt_internal_cross(void)
{
    return test_sm2_encrypt_internal_cross_impl(false);
}
