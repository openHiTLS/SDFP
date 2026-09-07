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
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>

#include "crypt_errno.h"
#include "crypt_eal_cipher.h"
#include "crypt_eal_provider.h"

#include "demo_tests.h"
#include "sdfp.h"

#define SM4_KEY_SIZE 16
#define SM4_BLOCK_SIZE 16
#define SM4_WRAPPED_KEY_LEN 16
#define SM4_WRAPPED_KEY_CAP 64

static const uint8_t g_sm4Key[SM4_KEY_SIZE] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
};

static const uint8_t g_sm4Iv[SM4_BLOCK_SIZE] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

static const uint8_t g_sm4Plain[SM4_BLOCK_SIZE] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
};

static int SM4_SetNoPadding(CRYPT_EAL_CipherCtx *ctx, const char *op)
{
    int32_t ret = CRYPT_EAL_CipherSetPadding(ctx, CRYPT_PADDING_NONE);
    if (ret != CRYPT_SUCCESS) {
        printf("%s SetPadding(NONE) error, ret=%08x\n", op, ret);
        return -1;
    }
    return 0;
}

static int SM4_Encrypt(int32_t cipherId, const uint8_t *key, const uint8_t *iv,
                       const uint8_t *plain, uint32_t plainLen,
                       uint8_t *cipher, uint32_t *cipherLen, int32_t buildin)
{
    CRYPT_EAL_CipherCtx *ctx = buildin
        ? CRYPT_EAL_CipherNewCtx(cipherId)
        : CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), cipherId, "provider=SDFProv");
    if (ctx == NULL) {
        printf("Enc NewCtx error\n");
        return -1;
    }
    uint32_t ivLen = (cipherId == CRYPT_CIPHER_SM4_ECB) ? 0 : 16;
    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, SM4_KEY_SIZE, iv, ivLen, true);
    if (ret == CRYPT_SUCCESS && SM4_SetNoPadding(ctx, "Encrypt") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (ret == CRYPT_SUCCESS) {
        *cipherLen = 32;
        ret = CRYPT_EAL_CipherUpdate(ctx, plain, plainLen, cipher, cipherLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t f = 32 - *cipherLen;
        ret = CRYPT_EAL_CipherFinal(ctx, cipher + *cipherLen, &f);
        *cipherLen += f;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);
    if (ret != CRYPT_SUCCESS) {
        printf("Encrypt error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int SM4_Decrypt(int32_t cipherId, const uint8_t *key, const uint8_t *iv,
                       const uint8_t *cipher, uint32_t cipherLen,
                       uint8_t *plain, uint32_t *plainLen, int32_t buildin)
{
    CRYPT_EAL_CipherCtx *ctx = buildin
        ? CRYPT_EAL_CipherNewCtx(cipherId)
        : CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), cipherId, "provider=SDFProv");
    if (ctx == NULL) {
        printf("Dec NewCtx error\n");
        return -1;
    }
    uint32_t ivLen = (cipherId == CRYPT_CIPHER_SM4_ECB) ? 0 : 16;
    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, SM4_KEY_SIZE, iv, ivLen, false);
    if (ret == CRYPT_SUCCESS && SM4_SetNoPadding(ctx, "Decrypt") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    if (ret == CRYPT_SUCCESS) {
        *plainLen = 32;
        ret = CRYPT_EAL_CipherUpdate(ctx, cipher, cipherLen, plain, plainLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t f = 32 - *plainLen;
        ret = CRYPT_EAL_CipherFinal(ctx, plain + *plainLen, &f);
        *plainLen += f;
    }
    CRYPT_EAL_CipherFreeCtx(ctx);
    if (ret != CRYPT_SUCCESS) {
        printf("Decrypt error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int test_sm4(int32_t cipherId, const char *name)
{
    const uint8_t *piv = (cipherId == CRYPT_CIPHER_SM4_ECB) ? NULL : g_sm4Iv;
    uint8_t cipher[32], out[32];
    uint32_t cLen, pLen;

    /* buildin encrypt -> provider decrypt */
    cLen = sizeof(cipher);
    if (SM4_Encrypt(cipherId, g_sm4Key, piv, g_sm4Plain, sizeof(g_sm4Plain), cipher, &cLen, 1) != 0) {
        return -1;
    }
    pLen = sizeof(out);
    if (SM4_Decrypt(cipherId, g_sm4Key, piv, cipher, cLen, out, &pLen, 0) != 0) {
        return -1;
    }
    if (pLen != sizeof(g_sm4Plain) || memcmp(out, g_sm4Plain, sizeof(g_sm4Plain)) != 0) {
        printf("[%s] test1 mismatch\n", name);
        return -1;
    }
    printf("[%s] buildin enc -> provider dec ok\n", name);

    /* provider encrypt -> buildin decrypt */
    cLen = sizeof(cipher);
    if (SM4_Encrypt(cipherId, g_sm4Key, piv, g_sm4Plain, sizeof(g_sm4Plain), cipher, &cLen, 0) != 0) {
        return -1;
    }
    pLen = sizeof(out);
    if (SM4_Decrypt(cipherId, g_sm4Key, piv, cipher, cLen, out, &pLen, 1) != 0) {
        return -1;
    }
    if (pLen != sizeof(g_sm4Plain) || memcmp(out, g_sm4Plain, sizeof(g_sm4Plain)) != 0) {
        printf("[%s] test2 mismatch\n", name);
        return -1;
    }
    printf("[%s] provider enc -> buildin dec ok\n", name);
    return 0;
}

static int SM4_GetKekIndex(uint32_t *kekIndex)
{
    if (kekIndex == NULL) {
        return -1;
    }

    const char *env = getenv("SDF_SM4_KEY_INDEX");
    if (env == NULL || env[0] == '\0') {
        printf("[sm4kek] SDF_SM4_KEY_INDEX is required\n");
        return -1;
    }

    errno = 0;
    char *end = NULL;
    unsigned long value = strtoul(env, &end, 0);
    if (errno != 0 || end == env || *end != '\0' || value == 0 || value > UINT32_MAX) {
        printf("[sm4kek] invalid SDF_SM4_KEY_INDEX=%s\n", env);
        return -1;
    }
    *kekIndex = (uint32_t)value;
    return 0;
}

static int SM4_RunProviderCtx(CRYPT_EAL_CipherCtx *ctx, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen, const char *name)
{
    uint32_t updateLen = *outLen;
    int32_t ret = CRYPT_EAL_CipherUpdate(ctx, in, inLen, out, &updateLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] Update error, ret=%08x\n", name, ret);
        return -1;
    }

    uint32_t finalLen = *outLen - updateLen;
    ret = CRYPT_EAL_CipherFinal(ctx, out + updateLen, &finalLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] Final error, ret=%08x\n", name, ret);
        return -1;
    }
    *outLen = updateLen + finalLen;
    return 0;
}

static int SM4_SetKekMode(CRYPT_EAL_CipherCtx *ctx, uint32_t kekIndex, const char *name)
{
    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_KEK_ID, &kekIndex, sizeof(kekIndex));
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] SET_KEK_ID error, ret=%08x\n", name, ret);
        return -1;
    }
    return 0;
}

static int SM4_InitBeforeKekCtrl(CRYPT_EAL_CipherCtx *ctx, int32_t cipherId, const uint8_t *iv, bool enc,
    bool useRawKey, const char *name)
{
    uint32_t ivLen = (cipherId == CRYPT_CIPHER_SM4_ECB) ? 0 : SM4_BLOCK_SIZE;
    const uint8_t *key = useRawKey ? g_sm4Key : NULL;
    uint32_t keyLen = useRawKey ? SM4_KEY_SIZE : 0;
    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, ivLen, enc);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] pre-init for KEK ctrl error, ret=%08x\n", name, ret);
        return -1;
    }
    return 0;
}

static int SM4_RejectZeroKekIndex(void)
{
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), CRYPT_CIPHER_SM4_ECB, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[sm4kek] NewCtx error\n");
        return -1;
    }
    if (SM4_InitBeforeKekCtrl(ctx, CRYPT_CIPHER_SM4_ECB, NULL, true, true, "sm4kek") != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    uint32_t kekIndex = 0;
    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_KEK_ID, &kekIndex, sizeof(kekIndex));
    CRYPT_EAL_CipherFreeCtx(ctx);
    if (ret != CRYPT_INVALID_ARG) {
        printf("[sm4kek] SET_KEK_ID zero unexpected ret=%08x\n", ret);
        return -1;
    }
    printf("[sm4kek] zero KEK index rejected ok\n");
    return 0;
}

static CRYPT_EAL_CipherCtx *SM4_NewGeneratedKekCtx(int32_t cipherId, const uint8_t *iv, bool enc,
    bool setKekByCtrl, uint32_t kekIndex, uint8_t *wrappedKey, uint32_t *wrappedLen, const char *name)
{
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), cipherId, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[%s] NewCtx error\n", name);
        return NULL;
    }
    if (SM4_InitBeforeKekCtrl(ctx, cipherId, iv, enc, setKekByCtrl, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return NULL;
    }
    if (setKekByCtrl && SM4_SetKekMode(ctx, kekIndex, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(ctx);
        return NULL;
    }

    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GEN_DEK_WITH_KEK, wrappedKey, *wrappedLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] GEN_DEK_WITH_KEK error, ret=%08x\n", name, ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return NULL;
    }
    *wrappedLen = SM4_WRAPPED_KEY_LEN;

    uint32_t ivLen = (cipherId == CRYPT_CIPHER_SM4_ECB) ? 0 : SM4_BLOCK_SIZE;
    ret = CRYPT_EAL_CipherInit(ctx, NULL, 0, iv, ivLen, enc);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] Init generated KEK ctx error, ret=%08x\n", name, ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return NULL;
    }
    return ctx;
}

static CRYPT_EAL_CipherCtx *SM4_NewImportedKekCtx(int32_t cipherId, const uint8_t *iv, bool enc,
    bool setKekByCtrl, uint32_t kekIndex, const uint8_t *wrappedKey, uint32_t wrappedLen, const char *name)
{
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(Demo_GetLibCtx(), cipherId, "provider=SDFProv");
    if (ctx == NULL) {
        printf("[%s] NewCtx error\n", name);
        return NULL;
    }
    if (setKekByCtrl) {
        if (SM4_InitBeforeKekCtrl(ctx, cipherId, iv, enc, true, name) != 0 ||
            SM4_SetKekMode(ctx, kekIndex, name) != 0) {
            CRYPT_EAL_CipherFreeCtx(ctx);
            return NULL;
        }
    }

    uint32_t ivLen = (cipherId == CRYPT_CIPHER_SM4_ECB) ? 0 : SM4_BLOCK_SIZE;
    int32_t ret = CRYPT_EAL_CipherInit(ctx, wrappedKey, wrappedLen, iv, ivLen, enc);
    if (ret != CRYPT_SUCCESS) {
        printf("[%s] Import wrapped key Init error, ret=%08x\n", name, ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return NULL;
    }
    return ctx;
}

static int test_sm4_kek_single(int32_t cipherId, const char *name, bool setKekByCtrl)
{
    const uint8_t *piv = (cipherId == CRYPT_CIPHER_SM4_ECB) ? NULL : g_sm4Iv;
    uint32_t kekIndex = 0;
    uint8_t wrapped[SM4_WRAPPED_KEY_CAP] = {0};
    uint8_t cipher[32], out[32];
    uint32_t wrappedLen = sizeof(wrapped);
    uint32_t cLen = sizeof(cipher);
    uint32_t pLen = sizeof(out);

    if (setKekByCtrl && SM4_GetKekIndex(&kekIndex) != 0) {
        return -1;
    }

    CRYPT_EAL_CipherCtx *encCtx = SM4_NewGeneratedKekCtx(cipherId, piv, true, setKekByCtrl,
        kekIndex, wrapped, &wrappedLen, name);
    if (encCtx == NULL) {
        return -1;
    }
    if (SM4_RunProviderCtx(encCtx, g_sm4Plain, sizeof(g_sm4Plain), cipher, &cLen, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(encCtx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(encCtx);

    CRYPT_EAL_CipherCtx *decCtx = SM4_NewImportedKekCtx(cipherId, piv, false, setKekByCtrl,
        kekIndex, wrapped, wrappedLen, name);
    if (decCtx == NULL) {
        return -1;
    }
    if (SM4_RunProviderCtx(decCtx, cipher, cLen, out, &pLen, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(decCtx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(decCtx);

    if (pLen != sizeof(g_sm4Plain) || memcmp(out, g_sm4Plain, sizeof(g_sm4Plain)) != 0) {
        printf("[%s] generated enc -> imported dec mismatch\n", name);
        return -1;
    }
    printf("[%s] generated internal enc -> imported internal dec ok\n", name);

    wrappedLen = sizeof(wrapped);
    pLen = sizeof(out);
    cLen = sizeof(cipher);
    CRYPT_EAL_CipherCtx *genDecCtx = SM4_NewGeneratedKekCtx(cipherId, piv, false, setKekByCtrl,
        kekIndex, wrapped, &wrappedLen, name);
    if (genDecCtx == NULL) {
        return -1;
    }

    CRYPT_EAL_CipherCtx *impEncCtx = SM4_NewImportedKekCtx(cipherId, piv, true, setKekByCtrl,
        kekIndex, wrapped, wrappedLen, name);
    if (impEncCtx == NULL) {
        CRYPT_EAL_CipherFreeCtx(genDecCtx);
        return -1;
    }
    if (SM4_RunProviderCtx(impEncCtx, g_sm4Plain, sizeof(g_sm4Plain), cipher, &cLen, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(impEncCtx);
        CRYPT_EAL_CipherFreeCtx(genDecCtx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(impEncCtx);

    if (SM4_RunProviderCtx(genDecCtx, cipher, cLen, out, &pLen, name) != 0) {
        CRYPT_EAL_CipherFreeCtx(genDecCtx);
        return -1;
    }
    CRYPT_EAL_CipherFreeCtx(genDecCtx);

    if (pLen != sizeof(g_sm4Plain) || memcmp(out, g_sm4Plain, sizeof(g_sm4Plain)) != 0) {
        printf("[%s] imported enc -> generated dec mismatch\n", name);
        return -1;
    }
    printf("[%s] imported internal enc -> generated internal dec ok\n", name);
    return 0;
}

int test_sm4_ecb(void)
{
    return test_sm4(CRYPT_CIPHER_SM4_ECB, "sm4ecb");
}

int test_sm4_cbc(void)
{
    return test_sm4(CRYPT_CIPHER_SM4_CBC, "sm4cbc");
}

int test_sm4_kek_cmd_cross(void)
{
    printf("\n===== SM4 KEK Cmd Cross Test =====\n");
    if (SM4_RejectZeroKekIndex() != 0) {
        return -1;
    }
    if (test_sm4_kek_single(CRYPT_CIPHER_SM4_ECB, "sm4ecb-kek-cmd", true) != 0) {
        return -1;
    }
    return test_sm4_kek_single(CRYPT_CIPHER_SM4_CBC, "sm4cbc-kek-cmd", true);
}

int test_sm4_internal_cross(void)
{
    printf("\n===== SM4 Internal KEK Cross Test =====\n");
    if (test_sm4_kek_single(CRYPT_CIPHER_SM4_ECB, "sm4ecb-kek-internal", false) != 0) {
        return -1;
    }
    return test_sm4_kek_single(CRYPT_CIPHER_SM4_CBC, "sm4cbc-kek-internal", false);
}
