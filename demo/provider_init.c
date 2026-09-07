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
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>

#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_provider.h"
#include "sdfp.h"

#include "demo_tests.h"

#define SDFP_PROVIDER_NAME "SDFProv"

static CRYPT_EAL_LibCtx *g_demoLibCtx = NULL;

CRYPT_EAL_LibCtx *Demo_GetLibCtx(void)
{
    if (g_demoLibCtx == NULL) {
        g_demoLibCtx = CRYPT_EAL_LibCtxNew();
    }
    return g_demoLibCtx;
}

void Demo_FreeLibCtx(void)
{
    CRYPT_EAL_LibCtxFree(g_demoLibCtx);
    g_demoLibCtx = NULL;
}

static int AddSdfLibPath(BSL_Param *params, uint32_t *idx)
{
    const char *sdfLibPath = getenv("SDF_LIB_PATH");
    if (params == NULL || idx == NULL || sdfLibPath == NULL || sdfLibPath[0] == '\0') {
        printf("SDF_LIB_PATH is empty, please export SDF_LIB_PATH=/path/to/libsdf.so\n");
        return -1;
    }
    (void)BSL_PARAM_InitValue(&params[*idx], SDFP_PARAM_SDF_LIB_PATH, BSL_PARAM_TYPE_OCTETS,
        (void *)sdfLibPath, (uint32_t)strlen(sdfLibPath));
    (*idx)++;
    return 0;
}

static int Provider_Load(BSL_Param *params)
{
    CRYPT_EAL_ProvMgrCtx *mgrCtx = NULL;
    CRYPT_EAL_LibCtx *libCtx = Demo_GetLibCtx();
    static int loadPathSet = 0;
    int32_t ret = CRYPT_SUCCESS;
    if (libCtx == NULL) {
        printf("LibCtxNew error\n");
        return -1;
    }
    if (!loadPathSet) {
        ret = CRYPT_EAL_ProviderSetLoadPath(libCtx, "./");
        if (ret != CRYPT_SUCCESS) {
            printf("SetLoadPath error, ret=%08x\n", ret);
            return -1;
        }
        loadPathSet = 1;
    }
    ret = CRYPT_EAL_ProviderLoad(libCtx, BSL_SAL_LIB_FMT_LIBSO, SDFP_PROVIDER_NAME, params, &mgrCtx);
    if (ret != CRYPT_SUCCESS) {
        printf("ProviderLoad error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

static int ParseUint32Env(const char *name, uint32_t *value, int *isSet)
{
    const char *env = getenv(name);
    if (env == NULL || env[0] == '\0') {
        *isSet = 0;
        return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long parsed = strtoul(env, &end, 0);
    if (errno != 0 || end == env || *end != '\0' || parsed == 0 || parsed > UINT32_MAX) {
        printf("%s is invalid: %s\n", name, env);
        return -1;
    }
    *value = (uint32_t)parsed;
    *isSet = 1;
    return 0;
}

int Provider_InitExternal(void)
{
    BSL_Param params[] = {{0}, BSL_PARAM_END};
    uint32_t idx = 0;

    if (AddSdfLibPath(params, &idx) != 0) {
        return -1;
    }
    return Provider_Load(params);
}

int Provider_InitInternal(void)
{
    const char *eccPass = getenv("SDF_ECC_KEY_PASS");
    const char *sm4Pass = getenv("SDF_SM4_KEY_PASS");
    uint32_t eccKeyIndex = 0;
    uint32_t sm4KeyIndex = 0;
    int eccIndexSet = 0;
    int sm4IndexSet = 0;
    BSL_Param params[] = {{0}, {0}, {0}, {0}, {0}, BSL_PARAM_END};
    uint32_t idx = 0;

    if (AddSdfLibPath(params, &idx) != 0) {
        return -1;
    }
    if (ParseUint32Env("SDF_ECC_KEY_INDEX", &eccKeyIndex, &eccIndexSet) != 0 ||
        ParseUint32Env("SDF_SM4_KEY_INDEX", &sm4KeyIndex, &sm4IndexSet) != 0) {
        return -1;
    }
    if (eccIndexSet) {
        (void)BSL_PARAM_InitValue(&params[idx], SDFP_PARAM_ECC_KEY_INDEX, BSL_PARAM_TYPE_UINT32,
            &eccKeyIndex, sizeof(eccKeyIndex));
        idx++;
    }
    if (eccPass != NULL && eccPass[0] != '\0') {
        (void)BSL_PARAM_InitValue(&params[idx], SDFP_PARAM_ECC_KEY_PASS, BSL_PARAM_TYPE_OCTETS,
            (void *)eccPass, (uint32_t)strlen(eccPass));
        idx++;
    }
    if (sm4IndexSet) {
        (void)BSL_PARAM_InitValue(&params[idx], SDFP_PARAM_SM4_KEY_INDEX, BSL_PARAM_TYPE_UINT32,
            &sm4KeyIndex, sizeof(sm4KeyIndex));
        idx++;
    }
    if (sm4Pass != NULL && sm4Pass[0] != '\0') {
        (void)BSL_PARAM_InitValue(&params[idx], SDFP_PARAM_SM4_KEY_PASS, BSL_PARAM_TYPE_OCTETS,
            (void *)sm4Pass, (uint32_t)strlen(sm4Pass));
        idx++;
    }
    return Provider_Load(params);
}

int Provider_Unload(void)
{
    int32_t ret = CRYPT_EAL_ProviderUnload(Demo_GetLibCtx(), BSL_SAL_LIB_FMT_LIBSO, SDFP_PROVIDER_NAME);
    if (ret != CRYPT_SUCCESS) {
        printf("ProviderUnload error, ret=%08x\n", ret);
        return -1;
    }
    return 0;
}

int Provider_Init(void)
{
    return Provider_InitExternal();
}
