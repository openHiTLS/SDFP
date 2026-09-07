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

static int SM2_Encrypt(uint8_t *pubkey, uint32_t publen,
                       uint8_t *msg, uint32_t msglen,
                       uint8_t *cipher, uint32_t *cipherlen, int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = buildin
        ? CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2)
        : CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE,
                                       "provider=SDFProv");
    if (ctx == NULL) {
        printf("Enc NewCtx error\n");
        return -1;
    }
    CRYPT_EAL_PkeyPub pub = { .id = CRYPT_PKEY_SM2, .key.eccPub = { pubkey, publen } };
    int32_t ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("SetPub error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_PkeyEncrypt(ctx, msg, msglen, cipher, cipherlen);
    if (ret != CRYPT_SUCCESS) {
        printf("Encrypt error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

static int SM2_Decrypt(uint8_t *prvkey, uint32_t prvlen,
                       uint8_t *cipher, uint32_t cipherlen,
                       uint8_t *plain, uint32_t *plainlen, int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = buildin
        ? CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2)
        : CRYPT_EAL_ProviderPkeyNewCtx(Demo_GetLibCtx(), CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE,
                                       "provider=SDFProv");
    if (ctx == NULL) {
        printf("Dec NewCtx error\n");
        return -1;
    }
    CRYPT_EAL_PkeyPrv prv = { .id = CRYPT_PKEY_SM2, .key.eccPrv = { prvkey, prvlen } };
    int32_t ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("SetPrv error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    ret = CRYPT_EAL_PkeyDecrypt(ctx, cipher, cipherlen, plain, plainlen);
    if (ret != CRYPT_SUCCESS) {
        printf("Decrypt error, ret=%08x\n", ret);
        CRYPT_EAL_PkeyFreeCtx(ctx);
        return -1;
    }
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return 0;
}

int test_sm2_encrypt(void)
{
    uint8_t msg[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    uint8_t cipher[256], plain[256];
    uint32_t cipherlen, plainlen;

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

    /* buildin encrypt -> provider decrypt */
    cipherlen = sizeof(cipher);
    if (SM2_Encrypt(pubkey, publen, msg, sizeof(msg), cipher, &cipherlen, 1) != 0) {
        return -1;
    }
    plainlen = sizeof(plain);
    if (SM2_Decrypt(prvkey, prvlen, cipher, cipherlen, plain, &plainlen, 0) != 0) {
        return -1;
    }
    if (plainlen != sizeof(msg) || memcmp(plain, msg, sizeof(msg)) != 0) {
        printf("[sm2enc] test1 mismatch\n");
        return -1;
    }
    printf("[sm2enc] buildin enc -> provider dec ok\n");

    /* provider encrypt -> buildin decrypt */
    cipherlen = sizeof(cipher);
    if (SM2_Encrypt(pubkey, publen, msg, sizeof(msg), cipher, &cipherlen, 0) != 0) {
        return -1;
    }
    plainlen = sizeof(plain);
    if (SM2_Decrypt(prvkey, prvlen, cipher, cipherlen, plain, &plainlen, 1) != 0) {
        return -1;
    }
    if (plainlen != sizeof(msg) || memcmp(plain, msg, sizeof(msg)) != 0) {
        printf("[sm2enc] test2 mismatch\n");
        return -1;
    }
    printf("[sm2enc] provider enc -> buildin dec ok\n");

    memset(prvkey, 0, sizeof(prvkey));
    return 0;
}
