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

#include <string.h>
#include <stdbool.h>

#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_params.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"
#include "crypt_eal_rand.h"

#include "sdfp_errno.h"
#include "provider.h"
#include "providerimpl.h"
#include "sdf_dl.h"

const CRYPT_EAL_AlgInfo g_EalKeyMgmt[] = {
    {CRYPT_PKEY_SM2, g_EalKeyMgmtSm2, CRYPT_EAL_ATTR},
    {CRYPT_PKEY_RSA, g_EalKeyMgmtRsa, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

const CRYPT_EAL_AlgInfo g_EalSigns[] = {
    {CRYPT_PKEY_SM2, g_EalSignSm2, CRYPT_EAL_ATTR},
    {CRYPT_PKEY_RSA, g_EalSignRsa, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

const CRYPT_EAL_AlgInfo g_EalAsymCiphers[] = {
    {CRYPT_PKEY_SM2, g_EalAsymCipherSm2, CRYPT_EAL_ATTR},
    {CRYPT_PKEY_RSA, g_EalAsymCipherRsa, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

const CRYPT_EAL_AlgInfo g_EalKeyExch[] = {
    {CRYPT_PKEY_SM2, g_EalExchSm2, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

const CRYPT_EAL_AlgInfo g_EalMds[] = {
    {CRYPT_MD_SM3, g_EalMdSm3, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

const CRYPT_EAL_AlgInfo g_EalSymCiphers[] = {
    {CRYPT_CIPHER_SM4_ECB, g_EalCipherSm4,    CRYPT_EAL_ATTR},
    {CRYPT_CIPHER_SM4_CBC, g_EalCipherSm4,    CRYPT_EAL_ATTR},
    {CRYPT_CIPHER_SM4_GCM, g_EalCipherSm4Gcm, CRYPT_EAL_ATTR},
    CRYPT_EAL_ALGINFO_END
};

static int32_t CRYPT_EAL_ProvQuery(void *provCtx, int32_t operaId, const CRYPT_EAL_AlgInfo **algInfos)
{
    (void)provCtx;
    int32_t ret = CRYPT_SUCCESS;
    switch (operaId) {
        case CRYPT_EAL_OPERAID_KEYMGMT:
            *algInfos = g_EalKeyMgmt;
            break;
        case CRYPT_EAL_OPERAID_SIGN:
            *algInfos = g_EalSigns;
            break;
        case CRYPT_EAL_OPERAID_ASYMCIPHER:
            *algInfos = g_EalAsymCiphers;
            break;
        case CRYPT_EAL_OPERAID_KEYEXCH:
            *algInfos = g_EalKeyExch;
            break;
        case CRYPT_EAL_OPERAID_HASH:
            *algInfos = g_EalMds;
            break;
        case CRYPT_EAL_OPERAID_SYMMCIPHER:
            *algInfos = g_EalSymCiphers;
            break;
        default:
            ret = CRYPT_NOT_SUPPORT;
            break;
    }
    return ret;
}

static void CleanProviderSecret(uint8_t **secret, uint32_t *secretLen)
{
    if (secret == NULL || secretLen == NULL || *secret == NULL) {
        return;
    }
    BSL_SAL_CleanseData(*secret, *secretLen);
    BSL_SAL_Free(*secret);
    *secret = NULL;
    *secretLen = 0;
}

static void CRYPT_EAL_ProvFreeInternal(CRYPT_EAL_ProvCtx *ctx, bool closeDevice)
{
    if (ctx == NULL) {
        return;
    }
    if (closeDevice && ctx->hDeviceHandle != NULL) {
        SDF_DL_CloseDevice(ctx->hDeviceHandle);
        ctx->hDeviceHandle = NULL;
    }
    BSL_SAL_FREE(ctx->sdfLibPath);
    CleanProviderSecret(&ctx->eccPass, &ctx->eccPassLen);
    CleanProviderSecret(&ctx->sm4Pass, &ctx->sm4PassLen);
    BSL_SAL_Free(ctx);
}

static void CRYPT_EAL_ProvFree(void *provCtx)
{
    if (provCtx == NULL) {
        return;
    }
    CRYPT_EAL_ProvCtx *ctx = (CRYPT_EAL_ProvCtx *)provCtx;
    (void)CRYPT_EAL_ProvFreeInternal(ctx, true);
    SDF_DL_Unload();
}

static CRYPT_EAL_Func g_EalProvOutFuncs[] = {
    {CRYPT_EAL_PROVCB_QUERY, (void *)CRYPT_EAL_ProvQuery},
    {CRYPT_EAL_PROVCB_FREE, (void *)CRYPT_EAL_ProvFree},
    {CRYPT_EAL_PROVCB_CTRL, NULL},
    {CRYPT_EAL_PROVCB_GETCAPS, NULL},
    CRYPT_EAL_FUNC_END
};

static int32_t CopyProviderSecret(BSL_Param *param, int32_t id, uint8_t **secret, uint32_t *secretLen)
{
    BSL_Param *secretParam = BSL_PARAM_FindParam(param, id);
    if (secretParam == NULL || secretParam->value == NULL || secretParam->valueLen == 0) {
        return CRYPT_SUCCESS;
    }
    *secret = BSL_SAL_Malloc(secretParam->valueLen);
    if (*secret == NULL) {
        return BSL_MALLOC_FAIL;
    }
    memcpy(*secret, secretParam->value, secretParam->valueLen);
    *secretLen = secretParam->valueLen;
    return CRYPT_SUCCESS;
}

static int32_t ParseProviderUint32(BSL_Param *param, int32_t id, uint32_t *value)
{
    BSL_Param *uintParam = BSL_PARAM_FindParam(param, id);
    if (uintParam == NULL || uintParam->value == NULL || uintParam->valueLen == 0) {
        return CRYPT_SUCCESS;
    }
    if (uintParam->valueLen != sizeof(uint32_t)) {
        return CRYPT_INVALID_ARG;
    }
    memcpy(value, uintParam->value, sizeof(*value));
    return CRYPT_SUCCESS;
}

static int32_t CopyStringValue(const void *value, uint32_t valueLen, char **copy)
{
    if (copy == NULL) {
        return CRYPT_INVALID_ARG;
    }
    *copy = NULL;
    if (value == NULL || valueLen == 0) {
        return CRYPT_SUCCESS;
    }
    char *tmp = BSL_SAL_Malloc(valueLen + 1u);
    if (tmp == NULL) {
        return BSL_MALLOC_FAIL;
    }
    memcpy(tmp, value, valueLen);
    tmp[valueLen] = '\0';
    *copy = tmp;
    return CRYPT_SUCCESS;
}

static int32_t CopySdfLibPath(BSL_Param *param, char **sdfLibPath)
{
    if (sdfLibPath == NULL) {
        return CRYPT_INVALID_ARG;
    }
    *sdfLibPath = NULL;
    if (param != NULL) {
        BSL_Param *libPathParam = BSL_PARAM_FindParam(param, SDFP_PARAM_SDF_LIB_PATH);
        if (libPathParam != NULL && libPathParam->value != NULL && libPathParam->valueLen > 0) {
            return CopyStringValue(libPathParam->value, libPathParam->valueLen, sdfLibPath);
        }
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_ProviderInit(CRYPT_EAL_ProvMgrCtx *mgrCtx, BSL_Param *param,
    CRYPT_EAL_Func *capFuncs, CRYPT_EAL_Func **outFuncs, void **provCtx)
{
    void *libCtx = NULL;
    CRYPT_EAL_ProvMgrCtrlCb mgrCtrl = NULL;
    int32_t index = 0;
    int32_t ret;

    while (capFuncs[index].id != 0) {
        if (capFuncs[index].id == CRYPT_EAL_CAP_MGRCTXCTRL) {
            mgrCtrl = capFuncs[index].func;
        }
        index++;
    }
    if (mgrCtrl == NULL) {
        return SDFP_ERR_NULL_INPUT;
    }
    ret = mgrCtrl(mgrCtx, CRYPT_EAL_MGR_GETLIBCTX, &libCtx, 0);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    /* Parse SDF library path only from explicit provider parameters. */
    char *sdfLibPath = NULL;
    ret = CopySdfLibPath(param, &sdfLibPath);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (sdfLibPath == NULL) {
        SDFP_LOG(SDFP_ERR_NULL_INPUT);
        return SDFP_ERR_NULL_INPUT;
    }
    ret = SDF_DL_Load(sdfLibPath);
    if (ret != 0) {
        SDFP_LOG(ret);
        BSL_SAL_Free(sdfLibPath);
        return ret;
    }

    CRYPT_EAL_ProvCtx *temp = BSL_SAL_Calloc(1u, sizeof(CRYPT_EAL_ProvCtx));
    if (temp == NULL) {
        SDF_DL_Unload();
        BSL_SAL_Free(sdfLibPath);
        return BSL_MALLOC_FAIL;
    }
    temp->libCtx = libCtx;
    temp->sdfLibPath = sdfLibPath;
    temp->eccKeyIndex = SDFP_INVALID_KEY_INDEX;

    if (param != NULL) {
        uint32_t eccKeyIndex = 0;
        ret = ParseProviderUint32(param, SDFP_PARAM_ECC_KEY_INDEX, &eccKeyIndex);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_ProvFreeInternal(temp, false);
            SDF_DL_Unload();
            return ret;
        }
        if (eccKeyIndex > INT32_MAX) {
            CRYPT_EAL_ProvFreeInternal(temp, false);
            SDF_DL_Unload();
            return CRYPT_INVALID_ARG;
        }
        temp->eccKeyIndex = (int32_t)eccKeyIndex;
        ret = CopyProviderSecret(param, SDFP_PARAM_ECC_KEY_PASS, &temp->eccPass, &temp->eccPassLen);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_ProvFreeInternal(temp, false);
            SDF_DL_Unload();
            return ret;
        }
        ret = ParseProviderUint32(param, SDFP_PARAM_SM4_KEY_INDEX, &temp->sm4KeyIndex);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_ProvFreeInternal(temp, false);
            SDF_DL_Unload();
            return ret;
        }
        ret = CopyProviderSecret(param, SDFP_PARAM_SM4_KEY_PASS, &temp->sm4Pass, &temp->sm4PassLen);
        if (ret != CRYPT_SUCCESS) {
            CRYPT_EAL_ProvFreeInternal(temp, false);
            SDF_DL_Unload();
            return ret;
        }
    }

    /* Initialize RNG before opening device (SDFX's OpenDevice also tries RandInit;
     * if we init first it will gracefully reuse ours). */
    ret = CRYPT_EAL_RandInit(CRYPT_RAND_AES256_CTR, NULL, NULL, NULL, 0);
    if (ret != CRYPT_SUCCESS && ret != CRYPT_EAL_ERR_DRBG_REPEAT_INIT) {
        CRYPT_EAL_ProvFreeInternal(temp, false);
        SDF_DL_Unload();
        return ret;
    }

    /* Open SDF device once at provider load */
    ret = SDF_DL_OpenDevice(&temp->hDeviceHandle);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        CRYPT_EAL_ProvFreeInternal(temp, false);
        SDF_DL_Unload();
        return SDFP_ERR_OPEN_DEVICE;
    }

    *provCtx = temp;
    *outFuncs = g_EalProvOutFuncs;
    return SDFP_SUCCESS;
}
