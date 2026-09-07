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

static uint32_t GetHashLen(const SDFP_RSA_Ctx *ctx)
{
    if (ctx->pad.type == EMSA_PKCSV15) {
        return CRYPT_EAL_MdGetDigestSize(ctx->pad.para.pkcsv15.mdId);
    }

    return (uint32_t)CRYPT_EAL_MdGetDigestSize(ctx->pad.para.pss.mdId);
}

static int32_t SignInputCheck(const SDFP_RSA_Ctx *ctx, const uint8_t *input, uint32_t inputLen,
    const uint8_t *out, const uint32_t *outLen)
{
    if (ctx == NULL || input == NULL || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        // Check whether the private key information exists.
        return CRYPT_RSA_NO_KEY_INFO;
    }
    // Check whether the length of the out is sufficient to place the signature information.
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    if ((*outLen) < BN_BITS_TO_BYTES(bits)) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    if (ctx->pad.type != EMSA_PKCSV15 && ctx->pad.type != EMSA_PSS) {
        // No padding type is set.
        return CRYPT_RSA_PAD_NO_SET_ERROR;
    }
    if (GetHashLen(ctx) != inputLen) {
        return CRYPT_RSA_ERR_ALGID;
    }
    return CRYPT_SUCCESS;
}

static int32_t PssPad(SDFP_RSA_Ctx *ctx, const uint8_t *input, uint32_t inputLen, uint8_t *out, uint32_t outLen)
{
    uint32_t saltLen = 0;
    bool kat = false; // mark
    if (ctx->pad.salt.data != NULL) {
        // If the salt contains data, that is the kat test.
        kat = true;
    }
    if (kat == true) {
        saltLen = ctx->pad.salt.len;
    } else if (ctx->pad.para.pss.saltLen != 0) {
        saltLen = ctx->pad.para.pss.saltLen;
    }
    int32_t ret = CRYPT_RSA_SetPss_ex(ctx, ctx->pad.para.pss.mdId, ctx->pad.para.pss.mgfId,
        saltLen, input, inputLen, out, outLen);
    return ret;
}

static int32_t CRYPT_RSA_SignData(SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    int32_t ret = SignInputCheck(ctx, data, dataLen, sign, signLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    uint32_t padLen = BN_BITS_TO_BYTES(bits);
    uint8_t *pad = BSL_SAL_Malloc(padLen);
    if (pad == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    switch (ctx->pad.type) {
        case EMSA_PKCSV15:
            ret = CRYPT_RSA_SetPkcsV15Type1_ex(ctx->pad.para.pkcsv15.mdId, data,
                dataLen, pad, padLen);
            break;
        case EMSA_PSS:
            ret = PssPad(ctx, data, dataLen, pad, padLen);
            break;
        default: // This branch cannot be entered because it's been verified before.
            ret = CRYPT_RSA_PAD_NO_SET_ERROR;
            break;
    }
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        RSArefPrivateKey sdfPrv = {0};
        PrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalPrivateKeyOperation_RSA(ctx->hSessionHandle, &sdfPrv,
                pad, padLen, sign, signLen);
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
        uint8_t *tmpSign = BSL_SAL_Calloc(1u, padLen);
        if (tmpSign == NULL) {
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            ret = CRYPT_MEM_ALLOC_FAIL;
            goto EXIT;
        }
        uint32_t tmpSignLen = padLen;
        ret = SDF_DL_InternalPrivateKeyOperation_RSA(ctx->hSessionHandle, ctx->keyIndex,
                pad, padLen, tmpSign, &tmpSignLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            BSL_SAL_CleanseData(tmpSign, padLen);
            BSL_SAL_Free(tmpSign);
            ret = SDFP_ERR_PRIV_KEY_OP;
            goto EXIT;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            BSL_SAL_CleanseData(tmpSign, padLen);
            BSL_SAL_Free(tmpSign);
            ret = SDFP_ERR_RELEASE_PRIV_ACCESS;
            goto EXIT;
        }
        if (tmpSignLen > *signLen) {
            BSL_SAL_CleanseData(tmpSign, padLen);
            BSL_SAL_Free(tmpSign);
            ret = CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            goto EXIT;
        }
        memcpy(sign, tmpSign, tmpSignLen);
        *signLen = tmpSignLen;
        BSL_SAL_CleanseData(tmpSign, padLen);
        BSL_SAL_Free(tmpSign);
    }
    ret = CRYPT_SUCCESS;
EXIT:
    (void)memset(pad, 0, padLen);
    BSL_SAL_FREE(pad);
    return ret;
}

static int32_t EAL_Md(CRYPT_MD_AlgId id, const uint8_t *in, uint32_t inLen,
        uint8_t *out, uint32_t *outLen)
{
    int32_t ret;
    if (out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (in == NULL && inLen != 0) {
        return CRYPT_NULL_INPUT;
    }

    CRYPT_EAL_MdCTX *ctx = CRYPT_EAL_MdNewCtx(id);
    if (ctx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    ret = CRYPT_EAL_MdInit(ctx);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    if (inLen != 0) {
        ret = CRYPT_EAL_MdUpdate(ctx, in, inLen);
        if (ret != CRYPT_SUCCESS) {
            goto EXIT;
        }
    }

    ret = CRYPT_EAL_MdFinal(ctx, out, outLen);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }

EXIT:
    CRYPT_EAL_MdFreeCtx(ctx);
    return ret;
}

static int32_t CRYPT_RSA_Sign(SDFP_RSA_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    uint8_t hash[64]; // 64 is max hash len
    uint32_t hashLen = sizeof(hash) / sizeof(hash[0]);
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret = EAL_Md(algId, data, dataLen, hash, &hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    return CRYPT_RSA_SignData(ctx, hash, hashLen, sign, signLen);
}

static int32_t VerifyInputCheck(const SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign)
{
    if (ctx == NULL || data == NULL || sign == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        // Check whether the private key information exists.
        return CRYPT_RSA_NO_KEY_INFO;
    }
    if (ctx->pad.type != EMSA_PKCSV15 && ctx->pad.type != EMSA_PSS) {
        // No padding type is set.
        return CRYPT_RSA_PAD_NO_SET_ERROR;
    }
    if (GetHashLen(ctx) != dataLen) {
        return CRYPT_RSA_ERR_ALGID;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_VerifyData(SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    uint8_t *pad = NULL;
    uint32_t saltLen = 0;
    int32_t ret = VerifyInputCheck(ctx, data, dataLen, sign);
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
        RSArefPublicKey sdfPub = {0};
        PubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalPublicKeyOperation_RSA(ctx->hSessionHandle, &sdfPub,
                (unsigned char *)sign, signLen, pad, &padLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto EXIT;
        }
    } else {
        ret = SDF_DL_InternalPublicKeyOperation_RSA(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)sign, signLen, pad, &padLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto EXIT;
        }
    }

    switch (ctx->pad.type) {
        case EMSA_PKCSV15:
            ret = CRYPT_RSA_VerifyPkcsV15Type1_ex(ctx->pad.para.pkcsv15.mdId, pad, padLen,
                data, dataLen);
            break;
        case EMSA_PSS:
            saltLen = (uint32_t)ctx->pad.para.pss.saltLen;
            if (ctx->pad.para.pss.mdId == 0) {
                ret = CRYPT_NULL_INPUT;
                goto EXIT;
            }
            ret = CRYPT_RSA_VerifyPss_ex(ctx, ctx->pad.para.pss.mdId, ctx->pad.para.pss.mgfId,
                saltLen, data, dataLen, pad, padLen);
            break;
        default: // This branch cannot be entered because it's been verified before.
            ret = CRYPT_RSA_PAD_NO_SET_ERROR;
    }
EXIT:
    (void)memset(pad, 0, padLen);
    BSL_SAL_FREE(pad);
    return ret;
}

static int32_t CRYPT_RSA_Verify(SDFP_RSA_Ctx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    uint8_t hash[64]; // 64 is max hash len
    uint32_t hashLen = sizeof(hash) / sizeof(hash[0]);
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret = EAL_Md(algId, data, dataLen, hash, &hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    return CRYPT_RSA_VerifyData(ctx, hash, hashLen, sign, signLen);
}

static int32_t CRYPT_RSA_UnPackPkcsV15Type1_ex(uint8_t *data, uint32_t dataLen, uint8_t *out, uint32_t *outLen)
{
    uint8_t *index = data;
    uint32_t tmpLen = dataLen;
    // Format of the data to be decrypted is EB = 00 || 01 || PS || 00 || T.
    // The PS padding is at least 8. Therefore, the length of the data to be decrypted is at least 11.
    if (dataLen < 11) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    if (*index != 0x0 || *(index + 1) != 0x01) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }

    index += 2; // Skip first 2 bytes.
    tmpLen -= 2; // Skip first 2 bytes.
    uint32_t padNum = 0;
    while (*index == 0xff) {
        index++;
        tmpLen--;
        padNum++;
    }
    if (padNum < 8) { // The PS padding is at least 8.
        return CRYPT_RSA_ERR_PAD_NUM;
    }
    if (tmpLen == 0 || *index != 0x0) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    index++;
    tmpLen--;

    if (tmpLen > *outLen) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    memcpy(out, index, tmpLen);
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t RecoverInputCheck(const SDFP_RSA_Ctx *ctx, const uint8_t *input, uint32_t inputLen,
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

static int32_t CRYPT_RSA_Recover(SDFP_RSA_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint8_t *out, uint32_t *outLen)
{
    int32_t ret = RecoverInputCheck(ctx, data, dataLen, out, outLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (data == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint8_t *emMsg = NULL;
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    uint32_t emLen = BN_BITS_TO_BYTES(bits);
    emMsg = BSL_SAL_Malloc(emLen);
    if (emMsg == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        RSArefPublicKey sdfPub = {0};
        PubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalPublicKeyOperation_RSA(ctx->hSessionHandle, &sdfPub,
                (unsigned char *)data, dataLen, emMsg, &emLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto ERR;
        }
    } else {
        ret = SDF_DL_InternalPublicKeyOperation_RSA(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, emMsg, &emLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_PUB_KEY_OP;
            goto ERR;
        }
    }

    switch (ctx->pad.type) { // Remove padding based on the padding type to obtain the plaintext.
        case RSAES_PKCSV15:
            ret = CRYPT_RSA_UnPackPkcsV15Type1_ex(emMsg, emLen, out, outLen);
            break;
        case RSA_NO_PAD:
            if (emLen > *outLen) {
                ret = CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
                goto ERR;
            }
            memcpy(out, emMsg, emLen);
            *outLen = emLen;
            break;
        default:
            ret = CRYPT_RSA_PAD_NO_SET_ERROR;
            goto ERR;
    }
ERR:
    (void)memset(emMsg, 0, emLen);
    BSL_SAL_FREE(emMsg);
    return ret;
}

const CRYPT_EAL_Func g_EalSignRsa[] = {
    {CRYPT_EAL_IMPLPKEYSIGN_SIGN, (CRYPT_EAL_ImplPkeySign)CRYPT_RSA_Sign},
    {CRYPT_EAL_IMPLPKEYSIGN_SIGNDATA, (CRYPT_EAL_ImplPkeySignData)CRYPT_RSA_SignData},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFY, (CRYPT_EAL_ImplPkeyVerify)CRYPT_RSA_Verify},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFYDATA, (CRYPT_EAL_ImplPkeyVerifyData)CRYPT_RSA_VerifyData},
    {CRYPT_EAL_IMPLPKEYSIGN_RECOVER, (CRYPT_EAL_ImplPkeyRecover)CRYPT_RSA_Recover},
    CRYPT_EAL_FUNC_END,
};
