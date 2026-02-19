#include <string.h>

#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_params.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "providerimpl.h"
#include "sdf_dl.h"
#include "bsl_err.h"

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

static void CRYPT_EAL_ProvFree(void *provCtx)
{
    if (provCtx == NULL) {
        return;
    }
    CRYPT_EAL_ProvCtx *ctx = (CRYPT_EAL_ProvCtx *)provCtx;
    if (ctx->hDeviceHandle != NULL) {
        SDF_DL_CloseDevice(ctx->hDeviceHandle);
        ctx->hDeviceHandle = NULL;
    }
    SDF_DL_Unload();
    BSL_SAL_FREE(ctx->sdfLibPath);
    if (ctx->pass != NULL) {
        (void)memset(ctx->pass, 0, ctx->passLen);
        BSL_SAL_Free(ctx->pass);
    }
    BSL_SAL_Free(ctx);
}

static CRYPT_EAL_Func g_EalProvOutFuncs[] = {
    {CRYPT_EAL_PROVCB_QUERY, (void *)CRYPT_EAL_ProvQuery},
    {CRYPT_EAL_PROVCB_FREE, (void *)CRYPT_EAL_ProvFree},
    {CRYPT_EAL_PROVCB_CTRL, NULL},
    {CRYPT_EAL_PROVCB_GETCAPS, NULL},
    CRYPT_EAL_FUNC_END
};

int32_t CRYPT_EAL_ProviderInit(CRYPT_EAL_ProvMgrCtx *mgrCtx, BSL_Param *param,
    CRYPT_EAL_Func *capFuncs, CRYPT_EAL_Func **outFuncs, void **provCtx)
{
    void *libCtx = NULL;
    CRYPT_EAL_ProvMgrCtrlCb mgrCtrl = NULL;
    int32_t index = 0;
    int32_t ret;
    while (capFuncs[index].id != 0) {
        switch (capFuncs[index].id) {
            case CRYPT_EAL_CAP_MGRCTXCTRL:
            mgrCtrl = capFuncs[index].func;
                break;
            default:
                break;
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

    /* Parse SDF library path from provider params and load via dlopen */
    char *sdfLibPath = NULL;
    if (param != NULL) {
        BSL_Param *libPathParam = BSL_PARAM_FindParam(param, CRYPT_CTRL_LIB_PATH);
        if (libPathParam != NULL && libPathParam->value != NULL && libPathParam->valueLen > 0) {
            sdfLibPath = BSL_SAL_Malloc(libPathParam->valueLen + 1);
            if (sdfLibPath == NULL) {
                return BSL_MALLOC_FAIL;
            }
            memcpy(sdfLibPath, libPathParam->value, libPathParam->valueLen);
            sdfLibPath[libPathParam->valueLen] = '\0';
        }
    }
    if (sdfLibPath == NULL) {
        BSL_ERR_PUSH_ERROR(SDFP_ERR_NULL_INPUT);
        return SDFP_ERR_NULL_INPUT;
    }
    ret = SDF_DL_Load(sdfLibPath);
    if (ret != 0) {
        BSL_ERR_PUSH_ERROR(ret);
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

    /* Open SDF device once at provider load */
    ret = SDF_DL_OpenDevice(&temp->hDeviceHandle);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(temp->sdfLibPath);
        BSL_SAL_Free(temp);
        SDF_DL_Unload();
        return SDFP_ERR_OPEN_DEVICE;
    }

    /* Parse optional SDF key password from provider params */
    if (param != NULL) {
        BSL_Param *passParam = BSL_PARAM_FindParam(param, CRYPT_CTRL_PASS);
        if (passParam != NULL && passParam->value != NULL && passParam->valueLen > 0) {
            temp->pass = BSL_SAL_Malloc(passParam->valueLen);
            if (temp->pass == NULL) {
                SDF_DL_CloseDevice(temp->hDeviceHandle);
                BSL_SAL_Free(temp->sdfLibPath);
                BSL_SAL_Free(temp);
                SDF_DL_Unload();
                return BSL_MALLOC_FAIL;
            }
            memcpy(temp->pass, passParam->value, passParam->valueLen);
            temp->passLen = passParam->valueLen;
        }
    }

    *provCtx = temp;
    *outFuncs = g_EalProvOutFuncs;
    return SDFP_SUCCESS;
}
