#include <string.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_params_key.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_utils.h"
#include "crypt_local_types.h"
#include "crypt_encode_internal.h"
#include "log.h"

static void *CRYPT_SM2_NewCtxEx(CRYPT_EAL_ProvCtx *provCtx, int32_t algId)
{
    CRYPT_SM2_Ctx *ctx = NULL;
    void *hDeviceHandle = NULL;
    void *hSessionHandle = NULL;
    int32_t ret;

    if (algId != CRYPT_PKEY_SM2)
        return NULL;

    ctx = BSL_SAL_Calloc(1u, sizeof(CRYPT_SM2_Ctx));
    if (ctx == NULL) {
        return NULL;
    }

    ret = SDF_OpenDevice(&hDeviceHandle);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_OpenDevice error, ret = %08x", ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }

    ret = SDF_OpenSession(hDeviceHandle, &hSessionHandle);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_OpenSession error, ret = %08x", ret);
        SDF_CloseDevice(hDeviceHandle);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    ctx->hSessionHandle = hSessionHandle;
    ctx->hDeviceHandle = hDeviceHandle;

    /* Copy password from provider context if available */
    if (provCtx != NULL && provCtx->pass != NULL && provCtx->passLen > 0) {
        ctx->pass = BSL_SAL_Malloc(provCtx->passLen);
        if (ctx->pass == NULL) {
            SDF_CloseSession(hSessionHandle);
            SDF_CloseDevice(hDeviceHandle);
            BSL_SAL_Free(ctx);
            return NULL;
        }
        memcpy(ctx->pass, provCtx->pass, provCtx->passLen);
        ctx->passLen = provCtx->passLen;
    }

    return ctx;
}

static int32_t CRYPT_SM2_Gen(CRYPT_SM2_Ctx *ctx)
{
    int32_t ret;
    ECCrefPublicKey *PublicKey = NULL;
    ECCrefPrivateKey *PrivateKey = NULL;

    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }

    PublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
    if (PublicKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    PrivateKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPrivateKey));
    if (PrivateKey == NULL) {
        BSL_SAL_Free(PublicKey);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    ret = SDF_GenerateKeyPair_ECC(ctx->hSessionHandle, SGD_SM2, 256, PublicKey, PrivateKey);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_GenerateKeyPair_ECC error, ret = %08x", ret);
        BSL_SAL_Free(PublicKey);
        BSL_SAL_Free(PrivateKey);
        return BSL_INTERNAL_EXCEPTION;
    }
    BSL_SAL_Free(ctx->PublicKey);
    BSL_SAL_Free(ctx->PrivateKey);
    ctx->PublicKey = PublicKey;
    ctx->PrivateKey = PrivateKey;

    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_SetPrvKeyEx(CRYPT_SM2_Ctx *ctx, const BSL_Param *para)
{
    ECCrefPrivateKey *PrivateKey = NULL;
    uint8_t zero[32] = {0};

    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_EccPrv prv = {0};
    (void)GetConstParamValue(para, CRYPT_PARAM_EC_PRVKEY, &prv.data, &prv.len);

    if ((prv.data == NULL) || (prv.len == 0)) {
        return CRYPT_NULL_INPUT;
    }
    if (prv.len > 32) {
        return CRYPT_INVALID_ARG;
    }
    if (memcmp(prv.data, zero, prv.len - 1) == 0) {
        // data with leading 0x00, use it as KeyIndex
        ctx->KeyIndex = prv.data[prv.len - 1];
    } else {
        PrivateKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPrivateKey));
        if (PrivateKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }
        PrivateKey->bits = 256;
        memcpy(PrivateKey->K + sizeof(PrivateKey->K) - prv.len, prv.data, prv.len);
        BSL_SAL_Free(ctx->PrivateKey);
        ctx->PrivateKey = PrivateKey;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_SetPubKeyEx(CRYPT_SM2_Ctx *ctx, const BSL_Param *para)
{
    ECCrefPublicKey *PublicKey = NULL;

    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_EccPub pub = {0};
    if (GetConstParamValue(para, CRYPT_PARAM_EC_PUBKEY, &pub.data, &pub.len) == NULL) {
        (void)GetConstParamValue(para, CRYPT_PARAM_PKEY_ENCODE_PUBKEY, (uint8_t **)&pub.data, &pub.len);
    }
    if ((pub.data == NULL) || (pub.len == 0)) {
        return CRYPT_NULL_INPUT;
    }
    // support uncompressed point only
    if (pub.len != SM2_POINT_COORDINATE_LEN || pub.data[0] != 0x04) {
        return CRYPT_INVALID_ARG;
    }
    PublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
    if (PublicKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    PublicKey->bits = 256;
    memcpy(PublicKey->x + sizeof(PublicKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
            pub.data + 1, SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(PublicKey->y + sizeof(PublicKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
            pub.data + 1 + SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    BSL_SAL_Free(ctx->PublicKey);
    ctx->PublicKey = PublicKey;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_GetPrvKeyEx(const CRYPT_SM2_Ctx *ctx, BSL_Param *para)
{
    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_EccPrv prv = {0};
    BSL_Param *paramPrv = GetParamValue(para, CRYPT_PARAM_EC_PRVKEY, &prv.data, &(prv.len));

    if ((prv.data == NULL) || (prv.len == 0)) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->KeyIndex == 0 && ctx->PrivateKey == NULL) {
        return CRYPT_ECC_PKEY_ERR_EMPTY_KEY;
    }
    if (prv.len < 32) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->KeyIndex != 0) {
        // data with leading 0x00, use it as KeyIndex
        memset(prv.data, 0x00, 31);
        prv.data[31] = ctx->KeyIndex;
    } else {
        memcpy(prv.data, ctx->PrivateKey->K + sizeof(ctx->PrivateKey->K) - 32, 32);
    }
    paramPrv->useLen = 32;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_GetPubKeyEx(const CRYPT_SM2_Ctx *ctx, BSL_Param *para)
{
    ECCrefPublicKey *PublicKey = NULL;
    int32_t ret;

    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_EccPub pub = {0};
    BSL_Param *paramPub = GetParamValue(para, CRYPT_PARAM_EC_PUBKEY, &pub.data, &(pub.len));
    if (paramPub == NULL) {
        paramPub = GetParamValue(para, CRYPT_PARAM_PKEY_ENCODE_PUBKEY, &pub.data, &(pub.len));
    }
    if ((pub.data == NULL) || (pub.len == 0)) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->KeyIndex == 0 && ctx->PublicKey == NULL) {
        return CRYPT_ECC_PKEY_ERR_EMPTY_KEY;
    }
    if (pub.len < SM2_POINT_COORDINATE_LEN) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->PublicKey != NULL) {
        PublicKey = ctx->PublicKey;
    } else {
        PublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
        if (PublicKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }

        ret = SDF_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->KeyIndex, PublicKey);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ExportSignPublicKey_ECC error, ret = %08x", ret);
            BSL_SAL_Free(PublicKey);
            return BSL_INTERNAL_EXCEPTION;
        }
    }

    pub.data[0] = 0x04;
    memcpy(pub.data + 1,
            PublicKey->x + sizeof(PublicKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(pub.data + 1 + SM2_POINT_SINGLE_COORDINATE_LEN,
            PublicKey->y + sizeof(PublicKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    paramPub->useLen = SM2_POINT_COORDINATE_LEN;

    if (PublicKey != ctx->PublicKey) {
        BSL_SAL_Free(PublicKey);
    }
    return CRYPT_SUCCESS;
}

static void CRYPT_SM2_FreeCtx(CRYPT_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    BSL_SAL_FREE(ctx->userId);
    BSL_SAL_FREE(ctx->PublicKey);
    BSL_SAL_FREE(ctx->PrivateKey);
    if (ctx->pass != NULL) {
        (void)memset(ctx->pass, 0, ctx->passLen);
        BSL_SAL_Free(ctx->pass);
    }
    SDF_CloseSession(ctx->hSessionHandle);
    SDF_CloseDevice(ctx->hDeviceHandle);
    BSL_SAL_FREE(ctx);
    return;
}

static CRYPT_SM2_Ctx *CRYPT_SM2_DupCtx(CRYPT_SM2_Ctx *ctx)
{
    int32_t ret;

    if (ctx == NULL) {
        return NULL;
    }

    CRYPT_SM2_Ctx *newCtx = BSL_SAL_Calloc(1u, sizeof(CRYPT_SM2_Ctx));
    if (newCtx == NULL) {
        return NULL;
    }

    GOTO_ERR_IF_SRC_NOT_NULL(newCtx->userId, ctx->userId, BSL_SAL_Dump(ctx->userId, ctx->userIdLen),
        CRYPT_MEM_ALLOC_FAIL);
    newCtx->userIdLen = ctx->userIdLen;

    if (ctx->PublicKey != NULL) {
        newCtx->PublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
        if (newCtx->PublicKey == NULL)
            goto ERR;

        *(newCtx->PublicKey) = *(ctx->PublicKey);
    }
    if (ctx->PrivateKey != NULL) {
        newCtx->PrivateKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPrivateKey));
        if (newCtx->PrivateKey == NULL)
            goto ERR;

        *(newCtx->PrivateKey) = *(ctx->PrivateKey);
    }
    if (ctx->hDeviceHandle != NULL) {
        ret = SDF_OpenDevice(&newCtx->hDeviceHandle);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_OpenDevice error, ret = %08x", ret);
            goto ERR;
        }
    }
    if (ctx->hSessionHandle != NULL) {
        ret = SDF_OpenSession(newCtx->hDeviceHandle, &newCtx->hSessionHandle);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_OpenSession error, ret = %08x", ret);
            goto ERR;
        }
    }
    newCtx->KeyIndex = ctx->KeyIndex;

    if (ctx->pass != NULL && ctx->passLen > 0) {
        newCtx->pass = BSL_SAL_Malloc(ctx->passLen);
        if (newCtx->pass == NULL) {
            goto ERR;
        }
        memcpy(newCtx->pass, ctx->pass, ctx->passLen);
        newCtx->passLen = ctx->passLen;
    }

    return newCtx;
ERR:
    CRYPT_SM2_FreeCtx(newCtx);
    return NULL;
}

static int32_t CRYPT_SM2_Check(uint32_t checkType, const CRYPT_SM2_Ctx *pkey1, const CRYPT_SM2_Ctx *pkey2)
{
    (void)pkey1;
    (void)pkey2;
    switch (checkType) {
        case CRYPT_PKEY_CHECK_KEYPAIR:
        case CRYPT_PKEY_CHECK_PRVKEY:
            return CRYPT_NOT_SUPPORT;
        default:
            return CRYPT_INVALID_ARG;
    }
}

static int32_t CRYPT_SM2_Cmp(const CRYPT_SM2_Ctx *a, const CRYPT_SM2_Ctx *b)
{
    if (a == NULL || b == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (a->PublicKey == NULL || b->PublicKey == NULL) {
        return CRYPT_NULL_INPUT;
    }
    
    // Compare public keys.
    RETURN_RET_IF(memcmp(a->PublicKey, b->PublicKey, sizeof(ECCrefPublicKey)), CRYPT_ECC_KEY_PUBKEY_NOT_EQUAL);

    return CRYPT_SUCCESS;
}

uint32_t CRYPT_SM2_GetBits_ex(const CRYPT_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    // The public key contains 2 coordinates. The public key flag occupies is 1 byte. 1 byte = 8 bits.
    return SM2_POINT_COORDINATE_LEN * 8;
}

uint32_t CRYPT_SM2_GetSignLen_ex(const CRYPT_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    uint32_t qLen = (256 / 8) + 1;
    uint32_t maxSignLen = 0;
    int32_t ret = CRYPT_EAL_GetSignEncodeLen_ex(qLen, qLen, &maxSignLen);
    if (ret != CRYPT_SUCCESS) {
        return 0;
    }
    return maxSignLen;
}

int32_t CRYPT_SM2_GetSecBits_ex(const CRYPT_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return 256 / 2;
}

static int32_t Sm2SetUserId(CRYPT_SM2_Ctx *ctx, const uint8_t *val, uint32_t len)
{
    ctx->userId = BSL_SAL_Calloc(len, 1u);
    if (ctx->userId == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    memcpy(ctx->userId, val, len);
    ctx->userIdLen = len;
    return CRYPT_SUCCESS;
}

static int32_t CtrlUserId(CRYPT_SM2_Ctx *ctx, const void *val, uint32_t len)
{
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len == 0 || len > SM2_MAX_ID_LENGTH) {
        return CRYPT_ECC_PKEY_ERR_CTRL_LEN;
    }
    BSL_SAL_FREE(ctx->userId);
    return Sm2SetUserId(ctx, val, len);
}

static int32_t CRYPT_SM2_GetLen(const CRYPT_SM2_Ctx *ctx, GetLenFunc func, void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(int32_t)) {
        return CRYPT_NULL_INPUT;
    }

    *(int32_t *)val = func(ctx);
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Ctrl(CRYPT_SM2_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret = CRYPT_SM2_ERR_UNSUPPORTED_CTRL_OPTION;
    switch (opt) {
        case CRYPT_CTRL_GET_BITS:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetBits_ex, val, len);
        case CRYPT_CTRL_GET_SIGNLEN:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetSignLen_ex, val, len);
        case CRYPT_CTRL_GET_SECBITS:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetSecBits_ex, val, len);
        case CRYPT_CTRL_SET_SM2_USER_ID:
            ret = CtrlUserId(ctx, val, len);
            break;
        case CRYPT_PARAM_SDF_KEY_INDEX:
            if (val == NULL || len != sizeof(uint32_t)) {
                return CRYPT_INVALID_ARG;
            }
            ctx->KeyIndex = *(uint32_t *)val;
            ret = CRYPT_SUCCESS;
            break;
        default:
            ret = CRYPT_SM2_ERR_UNSUPPORTED_CTRL_OPTION;
            break;
    }
    return ret;
}

static int32_t CRYPT_SM2_Import(CRYPT_SM2_Ctx *ctx, const BSL_Param *params)
{
    if (ctx == NULL || params == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret;

    /* Check for dedicated KeyIndex parameter first */
    const BSL_Param *keyIdx = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_SDF_KEY_INDEX);
    if (keyIdx != NULL && keyIdx->value != NULL && keyIdx->valueLen == sizeof(uint32_t)) {
        ctx->KeyIndex = *(const uint32_t *)keyIdx->value;
    }

    const BSL_Param *prv = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_EC_PRVKEY);
    const BSL_Param *pub = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_EC_PUBKEY);
    if (prv != NULL) {
        ret = CRYPT_SM2_SetPrvKeyEx(ctx, prv);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }
    if (pub != NULL) {
        ret = CRYPT_SM2_SetPubKeyEx(ctx, pub);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }

    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Export(const CRYPT_SM2_Ctx *ctx, BSL_Param *params)
{
    if (ctx == NULL || params == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t index = 0;
    uint8_t prvkey[32] = {0};
    uint8_t pubkey[65] = {0};
    uint32_t keyIndex = ctx->KeyIndex;
    CRYPT_EAL_ProcessFuncCb processCb = NULL;
    void *args = NULL;
    BSL_Param sm2Params[4] = {0};
    int32_t ret = CRYPT_GetPkeyProcessParams_ex(params, &processCb, &args);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (ctx->KeyIndex != 0) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_PARAM_SDF_KEY_INDEX,
            BSL_PARAM_TYPE_UINT32, &keyIndex, sizeof(keyIndex));
        sm2Params[index].useLen = sizeof(keyIndex);
        index++;
    }
    if (ctx->KeyIndex != 0 || ctx->PrivateKey != NULL) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_PARAM_EC_PRVKEY, BSL_PARAM_TYPE_OCTETS, prvkey, sizeof(prvkey));
        ret = CRYPT_SM2_GetPrvKeyEx(ctx, sm2Params);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        sm2Params[index].valueLen = sm2Params[index].useLen;
        index++;
    }
    if (ctx->KeyIndex != 0 || ctx->PublicKey != NULL) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_PARAM_EC_PUBKEY, BSL_PARAM_TYPE_OCTETS,
            pubkey, sizeof(pubkey));
        ret = CRYPT_SM2_GetPubKeyEx(ctx, sm2Params);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        sm2Params[index].valueLen = sm2Params[index].useLen;
        index++;
    }
    return processCb(sm2Params, args);
}

const CRYPT_EAL_Func g_EalKeyMgmtSm2[] = {
    {CRYPT_EAL_IMPLPKEYMGMT_NEWCTX, (CRYPT_EAL_ImplPkeyMgmtNewCtx)CRYPT_SM2_NewCtxEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GENKEY, (CRYPT_EAL_ImplPkeyMgmtGenKey)CRYPT_SM2_Gen},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPRV, (CRYPT_EAL_ImplPkeyMgmtSetPrv)CRYPT_SM2_SetPrvKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPUB, (CRYPT_EAL_ImplPkeyMgmtSetPub)CRYPT_SM2_SetPubKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPRV, (CRYPT_EAL_ImplPkeyMgmtGetPrv)CRYPT_SM2_GetPrvKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPUB, (CRYPT_EAL_ImplPkeyMgmtGetPub)CRYPT_SM2_GetPubKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_DUPCTX, (CRYPT_EAL_ImplPkeyMgmtDupCtx)CRYPT_SM2_DupCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_CHECK, (CRYPT_EAL_ImplPkeyMgmtCheck)CRYPT_SM2_Check},
    {CRYPT_EAL_IMPLPKEYMGMT_COMPARE, (CRYPT_EAL_ImplPkeyMgmtCompare)CRYPT_SM2_Cmp},
    {CRYPT_EAL_IMPLPKEYMGMT_CTRL, (CRYPT_EAL_ImplPkeyMgmtCtrl)CRYPT_SM2_Ctrl},
    {CRYPT_EAL_IMPLPKEYMGMT_FREECTX, (CRYPT_EAL_ImplPkeyMgmtFreeCtx)CRYPT_SM2_FreeCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_IMPORT, (CRYPT_EAL_ImplPkeyMgmtImport)CRYPT_SM2_Import},
    {CRYPT_EAL_IMPLPKEYMGMT_EXPORT, (CRYPT_EAL_ImplPkeyMgmtExport)CRYPT_SM2_Export},
    CRYPT_EAL_FUNC_END, 
};
