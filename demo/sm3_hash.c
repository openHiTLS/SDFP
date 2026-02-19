#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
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
    const uint8_t msg[] = "abc";
    const uint8_t expect[32] = {
        0x66,0xC7,0xF0,0xF4,0x62,0xEE,0xED,0xD9,
        0xD1,0xF2,0xD4,0x6B,0xDC,0x10,0xE4,0xE2,
        0x41,0x67,0xC4,0x87,0x5C,0xF2,0xF7,0xA2,
        0x29,0x7D,0xA0,0x2B,0x8F,0x4B,0xA8,0xE0
    };
    uint8_t out[32] = {0};
    uint32_t outLen = sizeof(out);

    if (Provider_Init() != 0) {
        return -1;
    }

    CRYPT_EAL_MdCTX *ctx = CRYPT_EAL_ProviderMdNewCtx(NULL, CRYPT_MD_SM3, CRYPT_EAL_ATTR);
    if (ctx == NULL) {
        printf("MdNewCtx failed\n");
        return -1;
    }

    int32_t ret = CRYPT_EAL_MdInit(ctx);
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdUpdate(ctx, msg, sizeof(msg) - 1);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdFinal(ctx, out, &outLen);
    }
    CRYPT_EAL_MdFreeCtx(ctx);

    if (ret != CRYPT_SUCCESS) {
        printf("SM3 hash failed, ret=%08x\n", ret);
        return -1;
    }
    if (outLen != sizeof(expect) || memcmp(out, expect, sizeof(expect)) != 0) {
        printf("SM3 hash mismatch\n");
        return -1;
    }
    printf("sm3 hash success\n");
    return 0;
}
