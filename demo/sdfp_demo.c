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
 * SDFP Provider Demo - main entry point.
 *
 * Each algorithm test is implemented in its own .c file.
 * This file only contains main() and the overall test runner.
 *
 * Usage:
 *   export SDF_LIB_PATH=/path/to/libsdf.so
 *   export SDF_ECC_KEY_INDEX=...    # required for SM2 internal key tests
 *   export SDF_ECC_KEY_PASS=...     # required for SM2 internal private-key operations
 *   export SDF_SM4_KEY_INDEX=...    # required for SM4 KEK tests
 *   ./sdfp_demo
 */
#include <stdio.h>

#include "crypt_eal_rand.h"

#include "demo_tests.h"

#define TOTAL_TESTS 16

int main(void)
{
    int failed = 0;

    /* Demo's own copy of openHiTLS (whole-archive) has a separate RNG global
     * from the provider's copy - must init independently. */
    int32_t ret = CRYPT_EAL_RandInit(CRYPT_RAND_AES256_CTR, NULL, NULL, NULL, 0);
    if (ret != 0) {
        printf("RandInit error, ret=%08x\n", ret);
        return -1;
    }

    if (Provider_InitExternal() != 0) {
        return -1;
    }

    printf("===== External Provider Tests =====\n");

    printf("===== SM3 Hash =====\n");
    if (test_sm3_hash() != 0) {
        printf("FAIL: sm3\n\n");
        failed++;
    } else {
        printf("PASS: sm3\n\n");
    }

    printf("===== SM4 ECB =====\n");
    if (test_sm4_ecb() != 0) {
        printf("FAIL: sm4_ecb\n\n");
        failed++;
    } else {
        printf("PASS: sm4_ecb\n\n");
    }

    printf("===== SM4 CBC =====\n");
    if (test_sm4_cbc() != 0) {
        printf("FAIL: sm4_cbc\n\n");
        failed++;
    } else {
        printf("PASS: sm4_cbc\n\n");
    }

    printf("===== SM4 GCM =====\n");
    if (test_sm4_gcm() != 0) {
        printf("FAIL: sm4_gcm\n\n");
        failed++;
    } else {
        printf("PASS: sm4_gcm\n\n");
    }

    printf("===== SM2 Encrypt =====\n");
    if (test_sm2_encrypt() != 0) {
        printf("FAIL: sm2_encrypt\n\n");
        failed++;
    } else {
        printf("PASS: sm2_encrypt\n\n");
    }

    printf("===== SM2 Sign =====\n");
    if (test_sm2_sign() != 0) {
        printf("FAIL: sm2_sign\n\n");
        failed++;
    } else {
        printf("PASS: sm2_sign\n\n");
    }

    printf("===== SM4 KEK Cmd Cross =====\n");
    if (test_sm4_kek_cmd_cross() != 0) {
        printf("FAIL: sm4_kek_cmd_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm4_kek_cmd_cross\n\n");
    }

    printf("===== SM2 Sign Cmd Internal Cross =====\n");
    if (test_sm2_sign_cmd_internal_cross() != 0) {
        printf("FAIL: sm2_sign_cmd_internal_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm2_sign_cmd_internal_cross\n\n");
    }

    printf("===== SM2 Encrypt Cmd Internal Cross =====\n");
    if (test_sm2_encrypt_cmd_internal_cross() != 0) {
        printf("FAIL: sm2_encrypt_cmd_internal_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm2_encrypt_cmd_internal_cross\n\n");
    }

    printf("===== SM2 Exchange Cmd Internal Access Control =====\n");
    if (test_sm2_exchange_cmd_internal_access_control() != 0) {
        printf("FAIL: sm2_exchange_cmd_internal_access_control\n\n");
        failed++;
    } else {
        printf("PASS: sm2_exchange_cmd_internal_access_control\n\n");
    }

    if (Provider_Unload() != 0) {
        return -1;
    }

    if (Provider_InitInternal() != 0) {
        return -1;
    }

    printf("===== Internal Provider Tests =====\n");

    printf("===== SM2 Encrypt External Under Internal Provider =====\n");
    if (test_sm2_encrypt() != 0) {
        printf("FAIL: sm2_encrypt_external_under_internal\n\n");
        failed++;
    } else {
        printf("PASS: sm2_encrypt_external_under_internal\n\n");
    }

    printf("===== SM2 Sign External Under Internal Provider =====\n");
    if (test_sm2_sign() != 0) {
        printf("FAIL: sm2_sign_external_under_internal\n\n");
        failed++;
    } else {
        printf("PASS: sm2_sign_external_under_internal\n\n");
    }

    printf("===== SM4 Internal KEK Cross =====\n");
    if (test_sm4_internal_cross() != 0) {
        printf("FAIL: sm4_internal_kek_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm4_internal_kek_cross\n\n");
    }

    printf("===== SM2 Sign Internal Cross =====\n");
    if (test_sm2_sign_internal_cross() != 0) {
        printf("FAIL: sm2_sign_internal_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm2_sign_internal_cross\n\n");
    }

    printf("===== SM2 Encrypt Internal Cross =====\n");
    if (test_sm2_encrypt_internal_cross() != 0) {
        printf("FAIL: sm2_encrypt_internal_cross\n\n");
        failed++;
    } else {
        printf("PASS: sm2_encrypt_internal_cross\n\n");
    }

    printf("===== SM2 Exchange Internal Access Control =====\n");
    if (test_sm2_exchange_internal_access_control() != 0) {
        printf("FAIL: sm2_exchange_internal_access_control\n\n");
        failed++;
    } else {
        printf("PASS: sm2_exchange_internal_access_control\n\n");
    }

    if (Provider_Unload() != 0) {
        return -1;
    }

    printf("===== Result: %d/%d passed =====\n", TOTAL_TESTS - failed, TOTAL_TESTS);
    Demo_FreeLibCtx();
    return failed > 0 ? -1 : 0;
}
