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

#include "bsl_list.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "crypt_params_key.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_utils.h"
#include "sdfp_errno.h"

/**
 * Derive SM2 public key from private key using built-in SM2 implementation.
 * This is needed when signing with a context that only has the private key,
 * to compute the Z value properly for SM2 signature.
 */
static int32_t DeriveSm2PublicKey(const SDFP_SM2_Ctx *ctx, EccPubKey *derivedPubKey)
{
    int32_t ret;
    CRYPT_EAL_PkeyCtx *sm2Ctx = NULL;
    CRYPT_EAL_PkeyPrv prvKey = {0};
    CRYPT_EAL_PkeyPub pubKey = {0};
    uint8_t pubKeyBuf[SM2_POINT_COORDINATE_LEN];

    /* Create built-in SM2 context (no provider specified = built-in) */
    sm2Ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
    if (sm2Ctx == NULL) {
        SDFP_LOG(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    /* Extract private key data (right-aligned in 64-byte field) */
    prvKey.id = CRYPT_PKEY_SM2;
    prvKey.key.eccPrv.data = ctx->privateKey->K + sizeof(ctx->privateKey->K) - SM2_POINT_SINGLE_COORDINATE_LEN;
    prvKey.key.eccPrv.len = SM2_POINT_SINGLE_COORDINATE_LEN;

    /* Set the private key */
    ret = CRYPT_EAL_PkeySetPrv(sm2Ctx, &prvKey);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        CRYPT_EAL_PkeyFreeCtx(sm2Ctx);
        return ret;
    }

    /* Generate the public key using CRYPT_CTRL_GEN_ECC_PUBLICKEY */
    ret = CRYPT_EAL_PkeyCtrl(sm2Ctx, CRYPT_CTRL_GEN_ECC_PUBLICKEY, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        CRYPT_EAL_PkeyFreeCtx(sm2Ctx);
        return ret;
    }

    /* Get the generated public key */
    pubKey.id = CRYPT_PKEY_SM2;
    pubKey.key.eccPub.data = pubKeyBuf;
    pubKey.key.eccPub.len = sizeof(pubKeyBuf);
    ret = CRYPT_EAL_PkeyGetPub(sm2Ctx, &pubKey);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        CRYPT_EAL_PkeyFreeCtx(sm2Ctx);
        return ret;
    }

    /* Copy the derived public key to output format */
    derivedPubKey->bits = 256;
    memcpy(derivedPubKey->x + sizeof(derivedPubKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
           pubKeyBuf + 1, SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(derivedPubKey->y + sizeof(derivedPubKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
           pubKeyBuf + 1 + SM2_POINT_SINGLE_COORDINATE_LEN, SM2_POINT_SINGLE_COORDINATE_LEN);

    CRYPT_EAL_PkeyFreeCtx(sm2Ctx);
    return CRYPT_SUCCESS;
}

/* SM2 curve parameters (GM/T 0003 / sm2p256v1) */
static const uint8_t SM2_PARAM_A[] = {
    0xFF,0xFF,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC
};
static const uint8_t SM2_PARAM_B[] = {
    0x28,0xE9,0xFA,0x9E,0x9D,0x9F,0x5E,0x34,0x4D,0x5A,0x9E,0x4B,0xCF,0x65,0x09,0xA7,
    0xF3,0x97,0x89,0xF5,0x15,0xAB,0x8F,0x92,0xDD,0xBC,0xBD,0x41,0x4D,0x94,0x0E,0x93
};
static const uint8_t SM2_PARAM_XG[] = {
    0x32,0xC4,0xAE,0x2C,0x1F,0x19,0x81,0x19,0x5F,0x99,0x04,0x46,0x6A,0x39,0xC9,0x94,
    0x8F,0xE3,0x0B,0xBF,0xF2,0x66,0x0B,0xE1,0x71,0x5A,0x45,0x89,0x33,0x4C,0x74,0xC7
};
static const uint8_t SM2_PARAM_YG[] = {
    0xBC,0x37,0x36,0xA2,0xF4,0xF6,0x77,0x9C,0x59,0xBD,0xCE,0xE3,0x6B,0x69,0x21,0x53,
    0xD0,0xA9,0x87,0x7C,0xC6,0x2A,0x47,0x40,0x02,0xDF,0x32,0xE5,0x21,0x39,0xF0,0xA0
};

/**
 * Compute SM2 message hash using software SM3:
 * Z = SM3(ENTL || userId || a || b || xG || yG || xA || yA)
 * e = SM3(Z || msg)
 */
static int32_t Sm2ComputeMsgHash(const SDFP_SM2_Ctx *ctx, EccPubKey *publicKey,
        const uint8_t *msg, uint32_t msgLen, uint8_t *tbs, uint32_t *tbsLen)
{
    int32_t ret;
    uint8_t z[SM3_MD_SIZE];
    uint32_t zLen = sizeof(z);

    /* Step 1: compute Z = SM3(ENTL || userId || a || b || xG || yG || xA || yA) */
    CRYPT_EAL_MdCtx *md = CRYPT_EAL_MdNewCtx(CRYPT_MD_SM3);
    if (md == NULL) {
        SDFP_LOG(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    ret = CRYPT_EAL_MdInit(md);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }

    /* ENTL: bit length of userId, 2 bytes big-endian */
    uint16_t entlBits = (uint16_t)(ctx->userIdLen * 8);
    uint8_t entl[2] = { (uint8_t)(entlBits >> 8), (uint8_t)(entlBits & 0xFF) };
    ret = CRYPT_EAL_MdUpdate(md, entl, 2);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }

    /* userId */
    if (ctx->userIdLen > 0) {
        ret = CRYPT_EAL_MdUpdate(md, ctx->userId, ctx->userIdLen);
        if (ret != CRYPT_SUCCESS) {
            SDFP_LOG(ret);
            goto err;
        }
    }

    /* SM2 curve parameters: a, b, xG, yG (each 32 bytes) */
    ret = CRYPT_EAL_MdUpdate(md, SM2_PARAM_A, SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, SM2_PARAM_B, SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, SM2_PARAM_XG, SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, SM2_PARAM_YG, SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }

    /* Public key coordinates xA, yA (last 32 bytes of 64-byte fields) */
    ret = CRYPT_EAL_MdUpdate(md, publicKey->x + sizeof(publicKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, publicKey->y + sizeof(publicKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }

    ret = CRYPT_EAL_MdFinal(md, z, &zLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }

    /* Step 2: compute e = SM3(Z || msg) */
    ret = CRYPT_EAL_MdInit(md);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, z, zLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdUpdate(md, msg, msgLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto err;
    }
    ret = CRYPT_EAL_MdFinal(md, tbs, tbsLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
    }

err:
    CRYPT_EAL_MdFreeCtx(md);
    return ret;
}

static int32_t CRYPT_SM2_SignData(SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    uint8_t *sign, uint32_t *signLen)
{
    int32_t ret;
    ECCSignature pucSignature = {0};
    if ((ctx == NULL) || (sign == NULL) || (signLen == NULL) || ((data == NULL) && (dataLen != 0))) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        ret = CRYPT_NULL_INPUT;
        goto EXIT;
    }
    if (*signLen < CRYPT_SM2_GetSignLen_ex(ctx)) {
        SDFP_LOG(CRYPT_SM2_BUFF_LEN_NOT_ENOUGH);
        ret = CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
        goto EXIT;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        SDFP_LOG(CRYPT_SM2_NO_PRVKEY);
        ret = CRYPT_SM2_NO_PRVKEY;
        goto EXIT;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        /* External key: use SDF_ExternalSign_ECC */
        ECCrefPrivateKey sdfPrv = {0};
        SDFP_SM2_EccPrvKeyToSdf(ctx->privateKey, &sdfPrv);
        ret = SDF_DL_ExternalSign_ECC(ctx->hSessionHandle, SGD_SM2_1, &sdfPrv,
                (unsigned char *)data, dataLen, &pucSignature);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_SIGN;
            goto EXIT;
        }
    } else {
        /* Internal key: use SDF_InternalSign_ECC */
        if (ctx->pass == NULL || ctx->passLen == 0) {
            SDFP_LOG(SDFP_ERR_MISSING_KEY_PASS);
            ret = SDFP_ERR_MISSING_KEY_PASS;
            goto EXIT;
        }
        ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex, ctx->pass, ctx->passLen);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_GET_PRIV_ACCESS;
            goto EXIT;
        }
        ret = SDF_DL_InternalSign_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            (void)SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
            ret = SDFP_ERR_SIGN;
            goto EXIT;
        }
        ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            ret = SDFP_ERR_RELEASE_PRIV_ACCESS;
            goto EXIT;
        }
    }

    ret = CRYPT_EAL_EncodeSign_ex(
                                  pucSignature.r + sizeof(pucSignature.r) - SM2_POINT_SINGLE_COORDINATE_LEN,
                                  pucSignature.s + sizeof(pucSignature.s) - SM2_POINT_SINGLE_COORDINATE_LEN,
                                  sign, signLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        goto EXIT;
    }
    ret = CRYPT_SUCCESS;
EXIT:
    BSL_SAL_CleanseData(&pucSignature, sizeof(pucSignature));
    return ret;
}

static int32_t CRYPT_SM2_VerifyData(const SDFP_SM2_Ctx *ctx, const uint8_t *data, uint32_t dataLen,
    const uint8_t *sign, uint32_t signLen)
{
    int32_t ret;
    ECCSignature pucSignature = {0};

    if ((ctx == NULL) || ((data == NULL) && (dataLen != 0)) || (sign == NULL) || (signLen == 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    ret = CRYPT_EAL_DecodeSign_ex(sign, signLen,
                                  pucSignature.r + sizeof(pucSignature.r) - SM2_POINT_SINGLE_COORDINATE_LEN,
                                  pucSignature.s + sizeof(pucSignature.s) - SM2_POINT_SINGLE_COORDINATE_LEN);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        return ret;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        SDFP_LOG(CRYPT_SM2_NO_PUBKEY);
        return CRYPT_SM2_NO_PUBKEY;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        /* External key: use SDF_ExternalVerify_ECC */
        ECCrefPublicKey sdfPub = {0};
        SDFP_SM2_EccPubKeyToSdf(ctx->publicKey, &sdfPub);
        ret = SDF_DL_ExternalVerify_ECC(ctx->hSessionHandle, SGD_SM2_1, &sdfPub,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return SDFP_ERR_VERIFY;
        }
    } else {
        /* Internal key: use SDF_InternalVerify_ECC */
        ret = SDF_DL_InternalVerify_ECC(ctx->hSessionHandle, ctx->keyIndex,
                (unsigned char *)data, dataLen, &pucSignature);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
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
        SDFP_LOG(CRYPT_EAL_ERR_ALGID);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || (sign == NULL) || (signLen == NULL) || ((data == NULL) && (dataLen != 0))) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        SDFP_LOG(CRYPT_SM2_NO_PRVKEY);
        return CRYPT_SM2_NO_PRVKEY;
    }
    if (ctx->keyIndex != SDFP_INVALID_KEY_INDEX && (ctx->pass == NULL || ctx->passLen == 0)) {
        SDFP_LOG(SDFP_ERR_MISSING_KEY_PASS);
        return SDFP_ERR_MISSING_KEY_PASS;
    }

    /* Compute the message hash */
    EccPubKey *pubKeyForHash = ctx->publicKey;
    EccPubKey derivedPubKey = {0};
    EccPubKey exportedPubKey = {0};

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey != NULL) {
        /* Use existing public key for Z computation */
    } else if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey != NULL) {
        /* External private key: derive public key from private key for proper Z computation */
        ret = DeriveSm2PublicKey(ctx, &derivedPubKey);
        if (ret != CRYPT_SUCCESS) {
            SDFP_LOG(ret);
            return ret;
        }
        pubKeyForHash = &derivedPubKey;
    } else {
        /* Internal key: export public key from device for Z computation */
        ECCrefPublicKey sdfPub = {0};
        ret = SDF_DL_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return SDFP_ERR_EXPORT_PUB_KEY;
        }
        SDFP_SM2_SdfPubKeyToEcc(&sdfPub, &exportedPubKey);
        pubKeyForHash = &exportedPubKey;
    }

    /* Standard SM2: e = SM3(Z || M) where Z = SM3(ID || PubKey) */
    ret = Sm2ComputeMsgHash(ctx, pubKeyForHash, data, dataLen, tbs, &tbsLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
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
        SDFP_LOG(CRYPT_EAL_ERR_ALGID);
        return CRYPT_EAL_ERR_ALGID;
    }
    if ((ctx == NULL) || ((data == NULL) && (dataLen != 0)) || (sign == NULL) || (signLen == 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        SDFP_LOG(CRYPT_SM2_NO_PUBKEY);
        return CRYPT_SM2_NO_PUBKEY;
    }

    EccPubKey *pubKeyForHash = ctx->publicKey;
    EccPubKey exportedPubKey = {0};

    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        /* Use existing public key for Z computation */
    } else {
        /* Internal key: export public key from device for Z computation */
        ECCrefPublicKey sdfPub = {0};
        ret = SDF_DL_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return SDFP_ERR_EXPORT_PUB_KEY;
        }
        SDFP_SM2_SdfPubKeyToEcc(&sdfPub, &exportedPubKey);
        pubKeyForHash = &exportedPubKey;
    }

    ret = Sm2ComputeMsgHash(ctx, pubKeyForHash, data, dataLen, tbs, &tbsLen);
    if (ret != CRYPT_SUCCESS) {
        SDFP_LOG(ret);
        return ret;
    }

    ret = CRYPT_SM2_VerifyData(ctx, tbs, tbsLen, sign, signLen);
    return ret;
}

const CRYPT_EAL_Func g_EalSignSm2[] = {
    {CRYPT_EAL_IMPLPKEYSIGN_SIGN, (CRYPT_EAL_ImplPkeySign)CRYPT_SM2_Sign},
    {CRYPT_EAL_IMPLPKEYSIGN_SIGNDATA, (CRYPT_EAL_ImplPkeySignData)CRYPT_SM2_SignData},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFY, (CRYPT_EAL_ImplPkeyVerify)CRYPT_SM2_Verify},
    {CRYPT_EAL_IMPLPKEYSIGN_VERIFYDATA, (CRYPT_EAL_ImplPkeyVerifyData)CRYPT_SM2_VerifyData},
    CRYPT_EAL_FUNC_END,
};
