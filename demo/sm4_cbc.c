#include <stdio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_cipher.h"
#include "crypt_eal_provider.h"
#include "provider.h"

static const uint8_t g_key[16] = {
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
    0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
};
static const uint8_t g_iv[16] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t g_plain[16] = {
    0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
    0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
};
static const uint8_t g_expect_cbc[16] = {
    0x5d,0x9d,0x4e,0xef,0xfa,0x91,0x51,0x57,
    0x6a,0xb7,0xf8,0xfd,0x0c,0x3d,0x0c,0x4e
};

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

static int test_raw_key(void)
{
    uint8_t cipher[32] = {0};
    uint32_t cipherLen = sizeof(cipher);
    uint8_t plainOut[32] = {0};
    uint32_t plainLen = sizeof(plainOut);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_CBC, CRYPT_EAL_ATTR);
    if (ctx == NULL) {
        printf("[raw] CipherNewCtx failed\n");
        return -1;
    }

    int32_t ret = CRYPT_EAL_CipherInit(ctx, g_key, sizeof(g_key), g_iv, sizeof(g_iv), true);
    if (ret == CRYPT_SUCCESS) {
        cipherLen = sizeof(cipher);
        ret = CRYPT_EAL_CipherUpdate(ctx, g_plain, sizeof(g_plain), cipher, &cipherLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(cipher) - cipherLen);
        ret = CRYPT_EAL_CipherFinal(ctx, cipher + cipherLen, &finalLen);
        cipherLen += finalLen;
    }
    if (ret != CRYPT_SUCCESS || cipherLen != sizeof(g_expect_cbc) ||
        memcmp(cipher, g_expect_cbc, sizeof(g_expect_cbc)) != 0) {
        printf("[raw] encrypt mismatch or failed, ret=%08x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    ret = CRYPT_EAL_CipherInit(ctx, g_key, sizeof(g_key), g_iv, sizeof(g_iv), false);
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

    if (ret != CRYPT_SUCCESS || plainLen != sizeof(g_plain) ||
        memcmp(plainOut, g_plain, sizeof(g_plain)) != 0) {
        printf("[raw] decrypt mismatch or failed, ret=%08x\n", ret);
        return -1;
    }
    printf("sm4 cbc (raw key) success\n");
    return 0;
}

static int test_kek_handle(uint32_t kekIndex)
{
    uint8_t wrapped[64] = {0};
    unsigned int wrappedLen = sizeof(wrapped);
    uint8_t cipher[32] = {0};
    uint32_t cipherLen = sizeof(cipher);
    uint8_t plainOut[32] = {0};
    uint32_t plainLen = sizeof(plainOut);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_CBC, CRYPT_EAL_ATTR);
    if (ctx == NULL) {
        printf("[kek-handle] CipherNewCtx failed\n");
        return -1;
    }
    if (CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SM4_SET_KEK_ID, &kekIndex, sizeof(kekIndex)) != CRYPT_SUCCESS) {
        printf("[kek-handle] SET_KEK_ID failed\n");
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }
    int32_t ret = CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SM4_GEN_DEK_WITH_KEK, wrapped, wrappedLen);
    if (ret != CRYPT_SUCCESS) {
        printf("[kek-handle] GEN_DEK_WITH_KEK failed, ret=%08x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    /* 使用生成的句柄（Init 传 NULL/0） */
    ret = CRYPT_EAL_CipherInit(ctx, NULL, 0, g_iv, sizeof(g_iv), true);
    if (ret == CRYPT_SUCCESS) {
        cipherLen = sizeof(cipher);
        ret = CRYPT_EAL_CipherUpdate(ctx, g_plain, sizeof(g_plain), cipher, &cipherLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(cipher) - cipherLen);
        ret = CRYPT_EAL_CipherFinal(ctx, cipher + cipherLen, &finalLen);
        cipherLen += finalLen;
    }
    if (ret != CRYPT_SUCCESS) {
        printf("[kek-handle] encrypt failed, ret=%08x\n", ret);
        CRYPT_EAL_CipherFreeCtx(ctx);
        return -1;
    }

    /* 复用句柄解密 */
    ret = CRYPT_EAL_CipherInit(ctx, NULL, 0, g_iv, sizeof(g_iv), false);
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

    if (ret != CRYPT_SUCCESS || plainLen != sizeof(g_plain) ||
        memcmp(plainOut, g_plain, sizeof(g_plain)) != 0) {
        printf("[kek-handle] decrypt mismatch or failed, ret=%08x\n", ret);
        return -1;
    }
    printf("sm4 cbc (kek handle reuse) success, wrappedLen=%u\n", wrappedLen);
    return 0;
}

static int test_kek_import(uint32_t kekIndex)
{
    uint8_t wrapped[64] = {0};
    unsigned int wrappedLen = sizeof(wrapped);
    uint8_t cipher[32] = {0};
    uint32_t cipherLen = sizeof(cipher);
    uint8_t plainOut[32] = {0};
    uint32_t plainLen = sizeof(plainOut);

    /* 先生成一个 KEK 包装的会话密钥密文 */
    CRYPT_EAL_CipherCtx *gen = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_CBC, CRYPT_EAL_ATTR);
    if (gen == NULL) {
        printf("[kek-import] gen CipherNewCtx failed\n");
        return -1;
    }
    if (CRYPT_EAL_CipherCtrl(gen, CRYPT_CTRL_SM4_SET_KEK_ID, &kekIndex, sizeof(kekIndex)) != CRYPT_SUCCESS) {
        printf("[kek-import] SET_KEK_ID failed\n");
        CRYPT_EAL_CipherFreeCtx(gen);
        return -1;
    }
    int32_t ret = CRYPT_EAL_CipherCtrl(gen, CRYPT_CTRL_SM4_GEN_DEK_WITH_KEK, wrapped, wrappedLen);
    CRYPT_EAL_CipherFreeCtx(gen);
    if (ret != CRYPT_SUCCESS) {
        printf("[kek-import] GEN_DEK_WITH_KEK failed, ret=%08x\n", ret);
        return -1;
    }

    /* 加密侧：用 wrapped 导入 */
    CRYPT_EAL_CipherCtx *enc = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_CBC, CRYPT_EAL_ATTR);
    if (enc == NULL) {
        printf("[kek-import] enc CipherNewCtx failed\n");
        return -1;
    }
    if (CRYPT_EAL_CipherCtrl(enc, CRYPT_CTRL_SM4_SET_KEK_ID, &kekIndex, sizeof(kekIndex)) != CRYPT_SUCCESS) {
        printf("[kek-import] enc SET_KEK_ID failed\n");
        CRYPT_EAL_CipherFreeCtx(enc);
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(enc, wrapped, wrappedLen, g_iv, sizeof(g_iv), true);
    if (ret == CRYPT_SUCCESS) {
        cipherLen = sizeof(cipher);
        ret = CRYPT_EAL_CipherUpdate(enc, g_plain, sizeof(g_plain), cipher, &cipherLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(cipher) - cipherLen);
        ret = CRYPT_EAL_CipherFinal(enc, cipher + cipherLen, &finalLen);
        cipherLen += finalLen;
    }
    CRYPT_EAL_CipherFreeCtx(enc);
    if (ret != CRYPT_SUCCESS) {
        printf("[kek-import] encrypt failed, ret=%08x\n", ret);
        return -1;
    }

    /* 解密侧：同样用 wrapped 导入 */
    CRYPT_EAL_CipherCtx *dec = CRYPT_EAL_ProviderCipherNewCtx(NULL, CRYPT_CIPHER_SM4_CBC, CRYPT_EAL_ATTR);
    if (dec == NULL) {
        printf("[kek-import] dec CipherNewCtx failed\n");
        return -1;
    }
    if (CRYPT_EAL_CipherCtrl(dec, CRYPT_CTRL_SM4_SET_KEK_ID, &kekIndex, sizeof(kekIndex)) != CRYPT_SUCCESS) {
        printf("[kek-import] dec SET_KEK_ID failed\n");
        CRYPT_EAL_CipherFreeCtx(dec);
        return -1;
    }
    ret = CRYPT_EAL_CipherInit(dec, wrapped, wrappedLen, g_iv, sizeof(g_iv), false);
    if (ret == CRYPT_SUCCESS) {
        plainLen = sizeof(plainOut);
        ret = CRYPT_EAL_CipherUpdate(dec, cipher, cipherLen, plainOut, &plainLen);
    }
    if (ret == CRYPT_SUCCESS) {
        uint32_t finalLen = (uint32_t)(sizeof(plainOut) - plainLen);
        ret = CRYPT_EAL_CipherFinal(dec, plainOut + plainLen, &finalLen);
        plainLen += finalLen;
    }
    CRYPT_EAL_CipherFreeCtx(dec);

    if (ret != CRYPT_SUCCESS || plainLen != sizeof(g_plain) ||
        memcmp(plainOut, g_plain, sizeof(g_plain)) != 0) {
        printf("[kek-import] decrypt mismatch or failed, ret=%08x\n", ret);
        return -1;
    }
    printf("sm4 cbc (kek import wrapped) success, wrappedLen=%u\n", wrappedLen);
    return 0;
}

int main(void)
{
    if (Provider_Init() != 0) {
        return -1;
    }

    if (test_raw_key() != 0) {
        return -1;
    }

    /* 默认 KEK 索引 1，可按设备实际调整，也可通过环境变量传入 */
    uint32_t kekIndex = 1;
    const char *kekEnv = getenv("SDF_KEK_INDEX");
    if (kekEnv != NULL && kekEnv[0] != '\0') {
        kekIndex = (uint32_t)strtoul(kekEnv, NULL, 0);
    }

    if (test_kek_handle(kekIndex) != 0) {
        return -1;
    }
    if (test_kek_import(kekIndex) != 0) {
        return -1;
    }

    printf("sm4 cbc all paths passed\n");
    return 0;
}
