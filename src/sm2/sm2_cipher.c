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
#include <stdint.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_utils.h"
#include "sdfp_errno.h"

static int32_t AllocEccCipher(uint32_t dataLen, ECCCipher **cipher)
{
    if (cipher == NULL) {
        return CRYPT_NULL_INPUT;
    }
    *cipher = NULL;
    if ((size_t)dataLen > UINT32_MAX - sizeof(ECCCipher)) {
        return CRYPT_INVALID_ARG;
    }

    *cipher = BSL_SAL_Calloc(1u, sizeof(ECCCipher) + (size_t)dataLen);
    return (*cipher == NULL) ? CRYPT_MEM_ALLOC_FAIL : CRYPT_SUCCESS;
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
        SDFP_LOG(ret);
        return ret;
    }

    ret = AllocEccCipher(datalen, &pucEncData);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        return ret;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        /* External key: use SDF_ExternalEncrypt_ECC */
        ECCrefPublicKey sdfPub = {0};
        SDFP_SM2_EccPubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalEncrypt_ECC(ctx->hSessionHandle, SGD_SM2_3, &sdfPub,
                (unsigned char *)data, datalen, pucEncData);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_ENCRYPT;
        }
    } else {
        /* Internal key: use SDF_InternalEncrypt_ECC */
        ret = SDF_DL_InternalEncrypt_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, datalen, pucEncData);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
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
        SDFP_LOG(ret);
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
        SDFP_LOG(ret);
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
        SDFP_LOG(ret);
        return ret;
    }

    ret = AllocEccCipher(datalen, &pucEncData);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        return ret;
    }

    ret = DecodeEncryptData(data, datalen, pucEncData);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        BSL_SAL_Free(pucEncData);
        return ret;
    }
    if (*outlen < pucEncData->L) {
        SDFP_LOG(CRYPT_SM2_BUFF_LEN_NOT_ENOUGH);
        BSL_SAL_Free(pucEncData);
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        /* External key: use SDF_ExternalDecrypt_ECC */
        ECCrefPrivateKey sdfPrv = {0};
        SDFP_SM2_EccPrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalDecrypt_ECC(ctx->hSessionHandle, SGD_SM2_3, &sdfPrv, pucEncData, out, outlen);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_DECRYPT;
        }
    } else {
        uint32_t tmpOutCap = (pucEncData->L == 0) ? 1u : pucEncData->L;
        uint32_t tmpOutLen = tmpOutCap;
        uint8_t *tmpOut = BSL_SAL_Calloc(1u, tmpOutCap);
        if (tmpOut == NULL) {
            SDFP_LOG(CRYPT_MEM_ALLOC_FAIL);
            BSL_SAL_Free(pucEncData);
            return CRYPT_MEM_ALLOC_FAIL;
        }
        /* Internal key: use SDF_InternalDecrypt_ECC */
        if (ctx->pass == NULL || ctx->passLen == 0) {
            SDFP_LOG(SDFP_ERR_MISSING_KEY_PASS);
            BSL_SAL_CleanseData(tmpOut, tmpOutCap);
            BSL_SAL_Free(tmpOut);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_MISSING_KEY_PASS;
        }
        ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex, ctx->pass, ctx->passLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            BSL_SAL_CleanseData(tmpOut, tmpOutCap);
            BSL_SAL_Free(tmpOut);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_GET_PRIV_ACCESS;
        }
        ret = SDF_DL_InternalDecrypt_ECC(ctx->hSessionHandle, ctx->keyIndex, SGD_SM2_3, pucEncData, tmpOut, &tmpOutLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            BSL_SAL_CleanseData(tmpOut, tmpOutCap);
            BSL_SAL_Free(tmpOut);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_DECRYPT;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            BSL_SAL_CleanseData(tmpOut, tmpOutCap);
            BSL_SAL_Free(tmpOut);
            BSL_SAL_Free(pucEncData);
            return SDFP_ERR_RELEASE_PRIV_ACCESS;
        }
        if (tmpOutLen > tmpOutCap || tmpOutLen > *outlen) {
            SDFP_LOG(CRYPT_SM2_BUFF_LEN_NOT_ENOUGH);
            BSL_SAL_CleanseData(tmpOut, tmpOutCap);
            BSL_SAL_Free(tmpOut);
            BSL_SAL_Free(pucEncData);
            return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
        }
        memcpy(out, tmpOut, tmpOutLen);
        *outlen = tmpOutLen;
        BSL_SAL_CleanseData(tmpOut, tmpOutCap);
        BSL_SAL_Free(tmpOut);
    }

    BSL_SAL_Free(pucEncData);
    return CRYPT_SUCCESS;
}

const CRYPT_EAL_Func g_EalAsymCipherSm2[] = {
    {CRYPT_EAL_IMPLPKEYCIPHER_ENCRYPT, (CRYPT_EAL_ImplPkeyEncrypt)CRYPT_SM2_Encrypt},
    {CRYPT_EAL_IMPLPKEYCIPHER_DECRYPT, (CRYPT_EAL_ImplPkeyDecrypt)CRYPT_SM2_Decrypt},
    CRYPT_EAL_FUNC_END
};
