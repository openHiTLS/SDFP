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

#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_eal_provider.h"

#include "demo_tests.h"

static int SM3_Hash(const uint8_t *msg, uint32_t msgLen,
                    uint8_t *out, uint32_t *outLen, int32_t buildin)
{
    CRYPT_EAL_MdCTX *ctx = buildin
        ? CRYPT_EAL_MdNewCtx(CRYPT_MD_SM3)
        : CRYPT_EAL_ProviderMdNewCtx(Demo_GetLibCtx(), CRYPT_MD_SM3, "provider=SDFProv");
    if (ctx == NULL) {
        printf("MdNewCtx error\n");
        return -1;
    }
    int32_t ret = CRYPT_EAL_MdInit(ctx);
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdUpdate(ctx, msg, msgLen);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdFinal(ctx, out, outLen);
    }
    CRYPT_EAL_MdFreeCtx(ctx);
    if (ret != CRYPT_SUCCESS) {
        printf("Hash error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

int test_sm3_hash(void)
{
    const uint8_t msg[] = "abc";
    uint8_t h1[32], h2[32];
    uint32_t l1 = 32, l2 = 32;

    if (SM3_Hash(msg, 3, h1, &l1, 1) != 0) {
        return -1;
    }
    if (SM3_Hash(msg, 3, h2, &l2, 0) != 0) {
        return -1;
    }
    if (l1 != l2 || memcmp(h1, h2, l1) != 0) {
        printf("[sm3] provider vs buildin mismatch\n");
        return -1;
    }
    printf("[sm3] cross-validation ok\n");
    return 0;
}
