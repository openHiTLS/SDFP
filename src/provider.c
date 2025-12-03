#include "bsl_sal.h"
#include "bsl_errno.h"
#include "bsl_params.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "providerimpl.h"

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
        default:
            ret = CRYPT_NOT_SUPPORT;
            break;
    }
    return ret;
}

static void CRYPT_EAL_ProvFree(void *provCtx)
{
    BSL_SAL_Free(provCtx);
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
    (void)param;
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
        return CRYPT_PROVIDER_NOT_SUPPORT;
    }
    ret = mgrCtrl(mgrCtx, CRYPT_EAL_MGR_GETLIBCTX, &libCtx, 0);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    CRYPT_EAL_ProvCtx *temp = BSL_SAL_Calloc(1u, sizeof(CRYPT_EAL_ProvCtx));
    if (temp == NULL) {
        return BSL_MALLOC_FAIL;
    }
    temp->libCtx = libCtx;
    *provCtx = temp;
    *outFuncs = g_EalProvOutFuncs;
    return CRYPT_SUCCESS;
}
