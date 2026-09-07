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

#include "bsl_sal.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"

#include "provider.h"
#include "sdfp_errno.h"
#include "bsl_bytes.h"
#include "crypt_utils.h"
#include "rsa_local.h"

/* Field-by-field custom → SDF key conversion */
static void PubKeyToSdf(const RsaPubKey *src, RSArefPublicKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->m, src->m, sizeof(dst->m));
    memcpy(dst->e, src->e, sizeof(dst->e));
}

static void PrvKeyToSdf(const RsaPrvKey *src, RSArefPrivateKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->m, src->m, sizeof(dst->m));
    memcpy(dst->e, src->e, sizeof(dst->e));
    memcpy(dst->d, src->d, sizeof(dst->d));
    memcpy(dst->prime[0], src->prime[0], sizeof(dst->prime[0]));
    memcpy(dst->prime[1], src->prime[1], sizeof(dst->prime[1]));
    memcpy(dst->pexp[0], src->pexp[0], sizeof(dst->pexp[0]));
    memcpy(dst->pexp[1], src->pexp[1], sizeof(dst->pexp[1]));
    memcpy(dst->coef, src->coef, sizeof(dst->coef));
}

static int32_t EncryptInputCheck(const SDFP_RSA_Ctx *ctx, const uint8_t *input, uint32_t inputLen,
    const uint8_t *out, const uint32_t *outLen)
{
    if (ctx == NULL || (input == NULL && inputLen != 0) || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        // Check whether the public key information exists.
        return CRYPT_RSA_NO_KEY_INFO;
    }
    // Check whether the length of the out is sufficient to place the encryption information.
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    if ((*outLen) < BN_BITS_TO_BYTES(bits)) { 
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    if (inputLen > BN_BITS_TO_BYTES(bits)) {
        return CRYPT_RSA_ERR_ENC_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_Encrypt(SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    uint8_t *out, uint32_t *outLen)
{
    uint32_t bits, padLen;
    uint8_t *pad = NULL;
    int32_t ret = EncryptInputCheck(ctx, data, dataLen, out, outLen);
    // The static function has pushed an error. The push error is not repeated here.
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    bits = CRYPT_RSA_GetBits_ex(ctx);
    padLen = BN_BITS_TO_BYTES(bits);
    pad = BSL_SAL_Malloc(padLen);
    if (pad == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    switch (ctx->pad.type) {
        case RSAES_PKCSV15_TLS:
        case RSAES_PKCSV15:
            ret = CRYPT_RSA_SetPkcsV15Type2_ex(ctx, data, dataLen, pad, padLen);
            if (ret != CRYPT_SUCCESS) {
                goto EXIT;
            }
            break;
        case RSAES_OAEP:
            ret = CRYPT_RSA_SetPkcs1Oaep_ex(ctx, data, dataLen, pad, padLen);
            if (ret != CRYPT_SUCCESS) {
                goto EXIT;
            }
            break;
        case RSA_NO_PAD:
            if (dataLen != padLen) {
                ret = CRYPT_RSA_ERR_ENC_INPUT_NOT_ENOUGH;
                goto EXIT;
            }
            (void)memcpy(pad, data, dataLen);
            break;
        default:
            ret = CRYPT_RSA_PAD_NO_SET_ERROR;
            goto EXIT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        RSArefPublicKey sdfPub = {0};
        PubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalPublicKeyOperation_RSA(ctx->hSessionHandle, &sdfPub,
                (unsigned char *)pad, padLen, out, outLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto EXIT;
        }
    } else {
        ret = SDF_DL_InternalPublicKeyOperation_RSA(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)pad, padLen, out, outLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto EXIT;
        }
    }
    ret = CRYPT_SUCCESS;
EXIT:
    (void)memset(pad, 0, padLen);
    BSL_SAL_FREE(pad);
    return ret;
}

static int32_t DecryptInputCheck(const SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    const uint8_t *out, const uint32_t *outLen)
{
    if (ctx == NULL || data == NULL || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        // Check whether the private key information exists.
        return CRYPT_RSA_NO_KEY_INFO;
    }

    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    if (dataLen != BN_BITS_TO_BYTES(bits)) {
        return CRYPT_RSA_ERR_DEC_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_Decrypt(SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint8_t *out, uint32_t *outLen)
{
    uint8_t *pad = NULL;
    int32_t ret = DecryptInputCheck(ctx, data, dataLen, out, outLen);
    // The static function has pushed an error. The push error is not repeated here.
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    uint32_t padLen = BN_BITS_TO_BYTES(bits);
    pad = BSL_SAL_Malloc(padLen);
    if (pad == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        RSArefPrivateKey sdfPrv = {0};
        PrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalPrivateKeyOperation_RSA(ctx->hSessionHandle, &sdfPrv,
                (unsigned char *)data, dataLen, pad, &padLen);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PRIV_KEY_OP;
            goto EXIT;
        }
    } else {
        if (ctx->pass == NULL || ctx->passLen == 0) {
            ret = SDFP_ERR_MISSING_KEY_PASS;
            SDFP_LOG(ret);
            goto EXIT;
        }
        ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex, ctx->pass, ctx->passLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_GET_PRIV_ACCESS;
            goto EXIT;
        }
        ret = SDF_DL_InternalPrivateKeyOperation_RSA(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, pad, &padLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            ret = SDFP_ERR_PRIV_KEY_OP;
            goto EXIT;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_RELEASE_PRIV_ACCESS;
            goto EXIT;
        }
    }

    switch (ctx->pad.type) {
        case RSAES_OAEP:
            ret = CRYPT_RSA_VerifyPkcs1Oaep_ex(&ctx->pad.para.oaep, pad, padLen, ctx->label.data, ctx->label.len,
                out, outLen);
            break;
        case RSAES_PKCSV15:
            ret = CRYPT_RSA_VerifyPkcsV15Type2_ex(pad, padLen, out, outLen);
            break;
        case RSAES_PKCSV15_TLS:
            ret = CRYPT_RSA_VerifyPkcsV15Type2TLS_ex(pad, padLen, out, outLen);
            break;
        case RSA_NO_PAD:
            if (padLen > *outLen) {
                ret = CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
                goto EXIT;
            }
            memcpy(out, pad, padLen);
            *outLen = padLen;
            break;
        default:
            ret = CRYPT_RSA_PAD_NO_SET_ERROR;
            break;
    }
EXIT:
    BSL_SAL_CleanseData(pad, padLen);
    BSL_SAL_FREE(pad);
    return ret;
}

const CRYPT_EAL_Func g_EalAsymCipherRsa[] = {
    {CRYPT_EAL_IMPLPKEYCIPHER_ENCRYPT, (CRYPT_EAL_ImplPkeyEncrypt)CRYPT_RSA_Encrypt},
    {CRYPT_EAL_IMPLPKEYCIPHER_DECRYPT, (CRYPT_EAL_ImplPkeyDecrypt)CRYPT_RSA_Decrypt},
    CRYPT_EAL_FUNC_END
};
