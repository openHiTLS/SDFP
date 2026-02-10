#include <string.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_encode_internal.h"
#include "log.h"

static int32_t Sm2ComputeMsgHash(const CRYPT_SM2_Ctx *ctx, ECCrefPublicKey *PublicKey, 
        const uint8_t *msg, uint32_t msgLen, uint8_t *tbs, uint32_t *tbsLen)
{
    int32_t ret;

    ret = SDF_HashInit(ctx->hSessionHandle, SGD_SM3, PublicKey, ctx->userId, ctx->userIdLen);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_HashInit error, ret = %08x", ret);
        return CRYPT_INVALID_ARG;
    }
    ret = SDF_HashUpdate(ctx->hSessionHandle, (unsigned char *)msg, msgLen);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_HashUpdate error, ret = %08x", ret);
        return CRYPT_INVALID_ARG;
    }
    ret = SDF_HashFinal(ctx->hSessionHandle, tbs, tbsLen);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_HashFinal error, ret = %08x", ret);
        return CRYPT_INVALID_ARG;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Sign(CRYPT_SM2_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    int32_t ret;
    uint8_t tbs[SM3_MD_SIZE];
    uint32_t tbsLen = sizeof(tbs);
    ECCSignature pucSignature = {0};

    if (algId != CRYPT_MD_SM3) {
        LOG_ERROR("algId %d error", algId);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || (sign == NULL) || (signLen == NULL) || ((data == NULL) && (dataLen != 0))) {
        LOG_ERROR("input param error");
        return CRYPT_NULL_INPUT;
    }
    if (*signLen < CRYPT_SM2_GetSignLen_ex(ctx)) {
        LOG_ERROR("sign buf len error, len = %u", *signLen);
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }

    // support key index and external key both
    if (ctx->KeyIndex != 0) {
        if (ctx->PublicKey == NULL) {
            ECCrefPublicKey *pucPublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
            if (pucPublicKey == NULL) {
                return CRYPT_MEM_ALLOC_FAIL;
            }

            ret = SDF_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->KeyIndex, pucPublicKey);
            if (ret != SDR_OK) {
                LOG_ERROR("SDF_ExportSignPublicKey_ECC error, ret = %08x", ret);
                BSL_SAL_Free(pucPublicKey);
                return CRYPT_SM2_INVALID_PRVKEY;
            }
            ctx->PublicKey = pucPublicKey;
            pucPublicKey = NULL;
        }
    } else {
        if (ctx->PrivateKey == NULL) {
            return CRYPT_SM2_NO_PRVKEY;
        }
        if (ctx->PublicKey == NULL) {
            return CRYPT_SM2_NO_PUBKEY;
        }
    }
    ret = Sm2ComputeMsgHash(ctx, ctx->PublicKey, data, dataLen, tbs, &tbsLen);
    if (ret != CRYPT_SUCCESS) {
        LOG_ERROR("Sm2ComputeMsgHash error, ret = %08x", ret);
        return ret;
    }

    // support key index and external key both
    if (ctx->KeyIndex != 0) {
        ret = SDF_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->KeyIndex,
                ctx->pass != NULL ? ctx->pass : (unsigned char *)DEFAULT_PASS,
                ctx->pass != NULL ? ctx->passLen : DEFAULT_PASS_LEN);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_GetPrivateKeyAccessRight error, ret = %08x", ret);
            return CRYPT_SM2_INVALID_PRVKEY;
        }
        ret = SDF_InternalSign_ECC(ctx->hSessionHandle, ctx->KeyIndex, tbs, tbsLen, &pucSignature);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_InternalSign_ECC error, ret = %08x", ret);
            (void)SDF_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->KeyIndex);
            return CRYPT_SM2_INVALID_PRVKEY;
        }
        ret = SDF_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->KeyIndex);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ReleasePrivateKeyAccessRight error, ret = %08x", ret);
            return CRYPT_SM2_INVALID_PRVKEY;
        }
    } else {
        ret = SDF_ExternalSign_ECC(ctx->hSessionHandle, SGD_SM2_1, ctx->PrivateKey, tbs, tbsLen, &pucSignature);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_InternalSign_ECC error, ret = %08x", ret);
            return CRYPT_SM2_INVALID_PRVKEY;
        }
    }

    ret = CRYPT_EAL_EncodeSign_ex(pucSignature.r + sizeof(pucSignature.r) - 32,
                                  pucSignature.s + sizeof(pucSignature.s) - 32,
                                  sign, signLen);
    if (ret != CRYPT_SUCCESS) {
        LOG_ERROR("CRYPT_EAL_EncodeSign error, ret = %08x", ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Verify(const CRYPT_SM2_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    int32_t ret;
    uint8_t tbs[SM3_MD_SIZE];
    uint32_t tbsLen = sizeof(tbs);
    ECCSignature pucSignature = {0};

    if (algId != CRYPT_MD_SM3) {
        LOG_ERROR("algId %d error", algId);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || ((data == NULL) && (dataLen != 0)) || (sign == NULL) || (signLen == 0)) {
        LOG_ERROR("input param error");
        return CRYPT_NULL_INPUT;
    }
    
    // support key index and external key both
    if (ctx->KeyIndex != 0 && ctx->PublicKey == NULL) {
        ECCrefPublicKey *pucPublicKey = BSL_SAL_Calloc(1u, sizeof(ECCrefPublicKey));
        if (pucPublicKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }
        ret = SDF_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->KeyIndex, pucPublicKey);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ExportSignPublicKey_ECC error, ret = %08x", ret);
            BSL_SAL_Free(pucPublicKey);
            return CRYPT_SM2_INVALID_PRVKEY;
        }
        ret = Sm2ComputeMsgHash(ctx, pucPublicKey, data, dataLen, tbs, &tbsLen);
        if (ret != CRYPT_SUCCESS) {
            LOG_ERROR("Sm2ComputeMsgHash error, ret = %08x", ret);
            BSL_SAL_Free(pucPublicKey);
            return ret;
        }
        BSL_SAL_Free(pucPublicKey);
    } else {
        if (ctx->PublicKey == NULL) {
            return CRYPT_SM2_NO_PUBKEY;
        }
        ret = Sm2ComputeMsgHash(ctx, ctx->PublicKey, data, dataLen, tbs, &tbsLen);
        if (ret != CRYPT_SUCCESS) {
            LOG_ERROR("Sm2ComputeMsgHash error, ret = %08x", ret);
            return ret;
        }
    }

    ret = CRYPT_EAL_DecodeSign_ex(sign, signLen,
                                  pucSignature.r + sizeof(pucSignature.r) - 32,
                                  pucSignature.s + sizeof(pucSignature.s) - 32);
    if (ret != CRYPT_SUCCESS) {
        LOG_ERROR("CRYPT_EAL_DecodeSign error, ret = %08x", ret);
        return ret;
    }

    // support key index and external key both
    if (ctx->KeyIndex != 0) {
        ret = SDF_InternalVerify_ECC(ctx->hSessionHandle, ctx->KeyIndex, tbs, tbsLen, &pucSignature);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_InternalVerify_ECC error, ret = %08x", ret);
            return CRYPT_SM2_VERIFY_FAIL; 
        }
    } else {
        ret = SDF_ExternalVerify_ECC(ctx->hSessionHandle, SGD_SM2_1, ctx->PublicKey, tbs, tbsLen, &pucSignature);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ExternalVerify_ECC error, ret = %08x", ret);
            return CRYPT_SM2_VERIFY_FAIL; 
        }
    }
    return CRYPT_SUCCESS;
}

const CRYPT_EAL_Func g_EalSignSm2[] = {
    {CRYPT_EAL_IMPLPKEYSIGN_SIGN, (CRYPT_EAL_ImplPkeySign)CRYPT_SM2_Sign},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFY, (CRYPT_EAL_ImplPkeyVerify)CRYPT_SM2_Verify},
    CRYPT_EAL_FUNC_END,
};
