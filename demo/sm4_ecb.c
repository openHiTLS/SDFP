#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_cipher.h"
#include "crypt_eal_provider.h"
#include "provider.h"

static int Provider_Init(void)
{
    CRYPT_EAL_ProvMgrCtx *mgrCtx = NULL;
    const char *sdfLibPath = getenv("SDF_LIB_PATH");
    const char *sdfPass = getenv("SDF_KEY_PASS");
    BSL_Param params[] = {{0}, {0}, BSL_PARAM_END};
    uint32_t index = 0;
    int32_t ret;

    if (sdfLibPath == NULL || sdfLibPath[0] == '\0') {
        printf("SDF_LIB_PATH is empty, please export SDF_LIB_PATH=/path/to/libsdf.so\n");
        return -1;
    }

    (void)BSL_PARAM_InitValue(&params[index], CRYPT_CTRL_LIB_PATH, BSL_PARAM_TYPE_OCTETS,
        (void *)sdfLibPath, (uint32_t)strlen(sdfLibPath));
    index++;
    if (sdfPass != NULL && sdfPass[0] != '\0') {
        (void)BSL_PARAM_InitValue(&params[index], CRYPT_CTRL_PASS, BSL_PARAM_TYPE_OCTETS,
            (void *)sdfPass, (uint32_t)strlen(sdfPass));
    }

    ret = CRYPT_EAL_ProviderSetLoadPath(NULL, "./");
    if (ret != CRYPT_SUCCESS) {
        printf("ProviderSetLoadPath error, ret=%08x\n", ret);
        return -1;
    }

    ret = CRYPT_EAL_ProviderLoad(NULL, BSL_SAL_LIB_FMT_LIBSO, "SDFProv", params, &mgrCtx);
    if (ret != CRYPT_SUCCESS) {
        printf("ProviderLoad error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

int main(void)
{
    const uint8_t key[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t plain[16] = {
        0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
        0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
    };
    const uint8_t expect[16] = {
        0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,
        0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46
    };

    uint8_t cipher[32] = {0};
    uint32_t cipherLen = sizeof(cipher);
    uint8_t plainOut[32] = {0};
    uint32_t plainLen = sizeof(plainOut);

    if (Provider_Init() != 0) {
        return -1;
    }

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_ECB, CRYPT_EAL_ATTR);
    if (ctx == NULL) {
        printf("CipherNewCtx failed\n");
        return -1;
    }

    int32_t ret = CRYPT_EAL_CipherInit(ctx, key, sizeof(key), NULL, 0, true);
    if (ret == CRYPT_SUCCESS) {
        cipherLen = sizeof(cipher);
        ret = CRYPT_EAL_CipherUpdate(ctx, plain, sizeof(plain), cipher, &cipherLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(cipher) - cipherLen);
        ret = CRYPT_EAL_CipherFinal(ctx, cipher + cipherLen, &finalLen);
        cipherLen += finalLen;
    }
    if (ret != CRYPT_SUCCESS) {
        printf("SM4 ECB encrypt failed, ret=%08x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    if (cipherLen != sizeof(expect) || memcmp(cipher, expect, sizeof(expect)) != 0) {
        printf("SM4 ECB cipher mismatch\n");
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_CipherInit(ctx, key, sizeof(key), NULL, 0, false);
    if (ret == CRYPT_SUCCESS) {
        plainLen = sizeof(plainOut);
        ret = CRYPT_EAL_CipherUpdate(ctx, cipher, cipherLen, plainOut, &plainLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(plainOut) - plainLen);
        ret = CRYPT_EAL_CipherFinal(ctx, plainOut + plainLen, &finalLen);
        plainLen += finalLen;
    }

    CRYPT_EAL_CipherFreeCtx(ctx);

    if (ret != CRYPT_SUCCESS) {
        printf("SM4 ECB decrypt failed, ret=%08x\n", ret);
        return -1;
    }
    if (plainLen != sizeof(plain) || memcmp(plainOut, plain, sizeof(plain)) != 0) {
        printf("SM4 ECB decrypt mismatch\n");
        return -1;
    }

    printf("sm4 ecb success\n");
    return 0;
}
