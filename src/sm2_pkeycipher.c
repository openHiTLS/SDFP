#include <string.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_encode_internal.h"
#include "bsl_err.h"
#include "sdfp_errno.h"

/* Field-by-field custom → SDF ECC key conversion */
static void EccPubKeyToSdf(const EccPubKey *src, ECCrefPublicKey *dst)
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

static int32_t EncryptInputCheck(const SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t datalen,
    const uint8_t *out, const uint32_t *outlen)
{
    // 0-length plaintext encryption is not supported.
    if (ctx == NULL || data == NULL || datalen == 0 || out == NULL || outlen == NULL || *outlen == 0) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t encodeLen = 0;
    int32_t ret = CRYPT_EAL_GetSm2EncryptDataEncodeLen_ex(SM2_POINT_SINGLE_COORDINATE_LEN, SM2_POINT_SINGLE_COORDINATE_LEN,
        SM3_MD_SIZE, datalen, &encodeLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (*outlen < encodeLen) {
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        return CRYPT_SM2_NO_PUBKEY;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Encrypt(SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t datalen, uint8_t *out, uint32_t *outlen)
{
    ECCCipher *pucEncData = NULL;

    int32_t ret = EncryptInputCheck(ctx, data, datalen, out, outlen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    pucEncData = BSL_SAL_Calloc(1u, sizeof(ECCCipher) + datalen);
    if (pucEncData == NULL) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    // support key index and external key both
    if (ctx->keyIndex >= 0) {
        ret = SDF_DL_InternalEncrypt_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, datalen, pucEncData);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_ENCRYPT;
        }
    } else {
        ECCrefPublicKey sdfPub = {0};
        EccPubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalEncrypt_ECC(ctx->hSessionHandle, SGD_SM2_3, &sdfPub,
                (unsigned char *)data, datalen, pucEncData);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_ENCRYPT;
        }
    }

    CRYPT_SM2_EncryptData encData = {
        .x = pucEncData->x + sizeof(pucEncData->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
        .xLen = SM2_POINT_SINGLE_COORDINATE_LEN,
        .y = pucEncData->y + sizeof(pucEncData->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
        .yLen = SM2_POINT_SINGLE_COORDINATE_LEN,
        .hash = pucEncData->M,   .hashLen = sizeof(pucEncData->M),
        .cipher = pucEncData->C, .cipherLen = pucEncData->L,
    };

    ret = CRYPT_EAL_EncodeSm2EncryptData_ex(&encData, out, outlen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(pucEncData);
        return ret;
    }

    BSL_SAL_Free(pucEncData);
    return CRYPT_SUCCESS;
}

static int32_t DecryptInputCheck(const SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t datalen,
    const uint8_t *out, const uint32_t *outlen)
{
    // 0-length plaintext decryption is not supported.
    if (ctx == NULL || data == NULL || datalen == 0 || out == NULL || outlen == NULL || *outlen == 0) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        return CRYPT_SM2_NO_PRVKEY;
    }
    return CRYPT_SUCCESS;
}

static int32_t DecodeEncryptData(const uint8_t *data, uint32_t datalen, ECCCipher *pucEncData)
{
    CRYPT_SM2_EncryptData encData = {
        .x = pucEncData->x + sizeof(pucEncData->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
        .xLen = SM2_POINT_SINGLE_COORDINATE_LEN,
        .y = pucEncData->y + sizeof(pucEncData->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
        .yLen = SM2_POINT_SINGLE_COORDINATE_LEN,
        .hash = pucEncData->M,   .hashLen = sizeof(pucEncData->M),
        .cipher = pucEncData->C, .cipherLen = datalen,
    };

    int32_t ret = CRYPT_EAL_DecodeSm2EncryptData_ex(data, datalen, &encData);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    pucEncData->L = encData.cipherLen;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Decrypt(SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t datalen, uint8_t *out, uint32_t *outlen)
{
    ECCCipher *pucEncData = NULL;

    // take out the c1
    int32_t ret = DecryptInputCheck(ctx, data, datalen, out, outlen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    pucEncData = BSL_SAL_Calloc(1u, sizeof(ECCCipher) + datalen);
    if (pucEncData == NULL) {
        BSL_ERR_PUSH_ERROR(ret);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    ret = DecodeEncryptData(data, datalen, pucEncData);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(pucEncData);
        return ret;
    }
    if (*outlen < pucEncData->L) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(pucEncData);
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }

    // Note that the decryption function is not included in GM/T 0018.
    // support key index and external key both
    if (ctx->keyIndex >= 0) {
        ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex,
                ctx->pass != NULL ? ctx->pass : (unsigned char *)DEFAULT_PASS,
                ctx->pass != NULL ? ctx->passLen : DEFAULT_PASS_LEN);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_GET_PRIV_ACCESS;
        }
        ret = SDF_DL_InternalDecrypt_ECC(ctx->hSessionHandle, ctx->keyIndex, pucEncData, out, outlen);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_DECRYPT;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_RELEASE_PRIV_ACCESS;
        }
    } else {
        ECCrefPrivateKey sdfPrv = {0};
        EccPrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalDecrypt_ECC(ctx->hSessionHandle, SGD_SM2_3, &sdfPrv, pucEncData, out, outlen);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_DECRYPT;
        }
    }

    BSL_SAL_Free(pucEncData);
    return CRYPT_SUCCESS;
}

const CRYPT_EAL_Func g_EalAsymCipherSm2[] = {
    {CRYPT_EAL_IMPLPKEYCIPHER_ENCRYPT, (CRYPT_EAL_ImplPkeyEncrypt)CRYPT_SM2_Encrypt},
    {CRYPT_EAL_IMPLPKEYCIPHER_DECRYPT, (CRYPT_EAL_ImplPkeyDecrypt)CRYPT_SM2_Decrypt},
    CRYPT_EAL_FUNC_END
};
