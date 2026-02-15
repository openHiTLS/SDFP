#include <string.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_encode_internal.h"
#include "bsl_err.h"
#include "sdfp_errno.h"

/* Field-by-field custom ↔ SDF ECC key conversion */
static void EccPubKeyToSdf(const EccPubKey *src, ECCrefPublicKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static void ToEccPubKey(const ECCrefPublicKey *src, EccPubKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static void EccPrvKeyToSdf(const EccPrvKey *src, ECCrefPrivateKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->K, src->K, sizeof(dst->K));
}

static int32_t Sm2ComputeMsgHash(const SDFP_SM2_Ctx *ctx, EccPubKey *publicKey, 
        const uint8_t *msg, uint32_t msgLen, uint8_t *tbs, uint32_t *tbsLen)
{
    int32_t ret;
    ECCrefPublicKey sdfPub = {0};
    EccPubKeyToSdf(publicKey, &sdfPub);

    ret = SDF_DL_HashInit(ctx->hSessionHandle, SGD_SM3, &sdfPub, ctx->userId, ctx->userIdLen);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    ret = SDF_DL_HashUpdate(ctx->hSessionHandle, (unsigned char *)msg, msgLen);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    ret = SDF_DL_HashFinal(ctx->hSessionHandle, tbs, tbsLen);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_SignData(SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    int32_t ret;
    ECCSignature pucSignature = {0};

    if ((ctx == NULL) || (sign == NULL) || (signLen == NULL) || ((data == NULL) && (dataLen != 0))) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (*signLen < CRYPT_SM2_GetSignLen_ex(ctx)) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }

    // support key index and external key both
    if (ctx->keyIndex >= 0) {
        ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex,
                ctx->pass != NULL ? ctx->pass : (unsigned char *)DEFAULT_PASS,
                ctx->pass != NULL ? ctx->passLen : DEFAULT_PASS_LEN);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_GET_PRIV_ACCESS;
        }
        ret = SDF_DL_InternalSign_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            return SDFP_ERR_SIGN;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_RELEASE_PRIV_ACCESS;
        }
    } else {
        if (ctx->privateKey == NULL) {
            return CRYPT_SM2_NO_PRVKEY;
        }
        ECCrefPrivateKey sdfPrv = {0};
        EccPrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalSign_ECC(ctx->hSessionHandle, SGD_SM2_1, &sdfPrv,
                (unsigned char *)data, dataLen, &pucSignature);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_SIGN;
        }
    }

    ret = CRYPT_EAL_EncodeSign_ex(pucSignature.r + sizeof(pucSignature.r) - 32,
                                  pucSignature.s + sizeof(pucSignature.s) - 32,
                                  sign, signLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_VerifyData(const SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    int32_t ret;
    ECCSignature pucSignature = {0};

    if ((ctx == NULL) || ((data == NULL) && (dataLen != 0)) || (sign == NULL) || (signLen == 0)) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_NULL_INPUT;
    }

    ret = CRYPT_EAL_DecodeSign_ex(sign, signLen,
                                  pucSignature.r + sizeof(pucSignature.r) - 32,
                                  pucSignature.s + sizeof(pucSignature.s) - 32);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    // support key index and external key both
    if (ctx->keyIndex >= 0) {
        ret = SDF_DL_InternalVerify_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_VERIFY; 
        }
    } else {
        if (ctx->publicKey == NULL) {
            return CRYPT_SM2_NO_PUBKEY;
        }
        ECCrefPublicKey sdfPub = {0};
        EccPubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalVerify_ECC(ctx->hSessionHandle, SGD_SM2_1, &sdfPub,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_VERIFY; 
        }
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Sign(SDFP_SM2_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    int32_t ret;
    uint8_t tbs[SM3_MD_SIZE];
    uint32_t tbsLen = sizeof(tbs);

    if (algId != CRYPT_MD_SM3) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || (sign == NULL) || (signLen == NULL) || ((data == NULL) && (dataLen != 0))) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    // support key index and external key both
    if (ctx->keyIndex >= 0) {
        if (ctx->publicKey == NULL) {
            ECCrefPublicKey sdfPub = {0};
            ret = SDF_DL_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub);
            if (ret != SDR_OK) {
                BSL_ERR_PUSH_ERROR(ret);
                return SDFP_ERR_EXPORT_PUB_KEY;
            }
            EccPubKey *pucPublicKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
            if (pucPublicKey == NULL) {
                return CRYPT_MEM_ALLOC_FAIL;
            }
            ToEccPubKey(&sdfPub, pucPublicKey);
            ctx->publicKey = pucPublicKey;
        }
    } else {
        if (ctx->privateKey == NULL) {
            return CRYPT_SM2_NO_PRVKEY;
        }
        if (ctx->publicKey == NULL) {
            return CRYPT_SM2_NO_PUBKEY;
        }
    }
    ret = Sm2ComputeMsgHash(ctx, ctx->publicKey, data, dataLen, tbs, &tbsLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    return CRYPT_SM2_SignData(ctx, tbs, tbsLen, sign, signLen);
}


static int32_t CRYPT_SM2_Verify(const SDFP_SM2_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    int32_t ret;
    uint8_t tbs[SM3_MD_SIZE];
    uint32_t tbsLen = sizeof(tbs);

    if (algId != CRYPT_MD_SM3) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || ((data == NULL) && (dataLen != 0)) || (sign == NULL) || (signLen == 0)) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_NULL_INPUT;
    }
    
    // support key index and external key both
    if (ctx->keyIndex >= 0 && ctx->publicKey == NULL) {
        ECCrefPublicKey sdfPub = {0};
        ret = SDF_DL_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_EXPORT_PUB_KEY;
        }
        EccPubKey tempPubKey = {0};
        ToEccPubKey(&sdfPub, &tempPubKey);
        ret = Sm2ComputeMsgHash(ctx, &tempPubKey, data, dataLen, tbs, &tbsLen);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    } else {
        if (ctx->publicKey == NULL) {
            return CRYPT_SM2_NO_PUBKEY;
        }
        ret = Sm2ComputeMsgHash(ctx, ctx->publicKey, data, dataLen, tbs, &tbsLen);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    return CRYPT_SM2_VerifyData(ctx, tbs, tbsLen, sign, signLen);
}

const CRYPT_EAL_Func g_EalSignSm2[] = {
    {CRYPT_EAL_IMPLPKEYSIGN_SIGN, (CRYPT_EAL_ImplPkeySign)CRYPT_SM2_Sign},
    {CRYPT_EAL_IMPLPKEYSIGN_SIGNDATA, (CRYPT_EAL_ImplPkeySignData)CRYPT_SM2_SignData},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFY, (CRYPT_EAL_ImplPkeyVerify)CRYPT_SM2_Verify},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFYDATA, (CRYPT_EAL_ImplPkeyVerifyData)CRYPT_SM2_VerifyData},
    CRYPT_EAL_FUNC_END,
};
