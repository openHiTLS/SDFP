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
#include "crypt_params_key.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sm2_local.h"
#include "crypt_utils.h"
#include "sdfp_errno.h"

static void *CRYPT_SM2_NewCtxEx(CRYPT_EAL_ProvCtx *provCtx, int32_t algId)
{
    SDFP_SM2_Ctx *ctx = NULL;
    void *hSessionHandle = NULL;
    int32_t ret;

    if (algId != CRYPT_PKEY_SM2 || provCtx == NULL) {
        return NULL;
    }

    ctx = BSL_SAL_Calloc(1u, sizeof(SDFP_SM2_Ctx));
    if (ctx == NULL) {
        return NULL;
    }

    ctx->keyIndex = provCtx->eccKeyIndex;

    ctx->hDeviceHandle = provCtx->hDeviceHandle;
    ctx->libCtx = provCtx->libCtx;

    ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &hSessionHandle);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    ctx->hSessionHandle = hSessionHandle;

    /* Copy ECC password from provider context if available. This does not select internal mode by itself. */
    if (provCtx->eccPass != NULL && provCtx->eccPassLen > 0) {
        ctx->pass = BSL_SAL_Malloc(provCtx->eccPassLen);
        if (ctx->pass == NULL) {
            SDF_DL_CloseSession(hSessionHandle);
            BSL_SAL_Free(ctx);
            return NULL;
        }
        memcpy(ctx->pass, provCtx->eccPass, provCtx->eccPassLen);
        ctx->passLen = provCtx->eccPassLen;
    }

    return ctx;
}

static void SDFP_SM2_CleanAgreement(SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->hAgreementHandle != NULL && ctx->hSessionHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hAgreementHandle);
    }
    ctx->hAgreementHandle = NULL;
}

static int32_t CRYPT_SM2_Gen(SDFP_SM2_Ctx *ctx)
{
    int32_t ret;

    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }

    /* Key exchange mode: keyUsage == KEY_USAGE_EXCH */
    if (ctx->keyUsage == KEY_USAGE_EXCH) {
        if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
            return CRYPT_SM2_NO_PRVKEY;
        }
        if (ctx->server == 1) {
            /* Sponsor: generate agreement data */
            ECCrefPublicKey sdfSelfPub = {0};
            ECCrefPublicKey sdfTmpPub = {0};
            void *hAgreementHandle = NULL;
            EccPubKey *tmpKey = NULL;
            EccPubKey *pubKey = NULL;

            SDFP_SM2_CleanAgreement(ctx);
            BSL_SAL_Free(ctx->tmpPubKey);
            ctx->tmpPubKey = NULL;

            ret = SDFP_SM2_GetPrivateKeyAccess(ctx);
            if (ret != CRYPT_SUCCESS) {
                SDFP_LOG(ret);
                return ret;
            }
            ret = SDF_DL_GenerateAgreementDataWithECC(ctx->hSessionHandle, ctx->keyIndex,
                    128, ctx->userId, ctx->userIdLen,
                    &sdfSelfPub, &sdfTmpPub, &hAgreementHandle);
            int32_t accessRet = SDFP_SM2_ReleasePrivateKeyAccess(ctx);
            if (accessRet != CRYPT_SUCCESS) {
                if (ret != SDR_OK) {
                    SDFP_LOG(ret);
                }
                SDFP_LOG(accessRet);
                if (hAgreementHandle != NULL) {
                    (void)SDF_DL_DestroyKey(ctx->hSessionHandle, hAgreementHandle);
                }
                return accessRet;
            }
            if (ret != SDR_OK) {
                SDFP_LOG(ret);
                return SDFP_ERR_KEY_EXCHANGE;
            }

            /* Save self ephemeral public key */
            tmpKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
            if (tmpKey == NULL) {
                (void)SDF_DL_DestroyKey(ctx->hSessionHandle, hAgreementHandle);
                return CRYPT_MEM_ALLOC_FAIL;
            }
            SDFP_SM2_SdfPubKeyToEcc(&sdfTmpPub, tmpKey);

            /* Save self static public key if not set */
            if (ctx->publicKey == NULL) {
                pubKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
                if (pubKey == NULL) {
                    (void)SDF_DL_DestroyKey(ctx->hSessionHandle, hAgreementHandle);
                    BSL_SAL_Free(tmpKey);
                    return CRYPT_MEM_ALLOC_FAIL;
                }
                SDFP_SM2_SdfPubKeyToEcc(&sdfSelfPub, pubKey);
            }

            ctx->hAgreementHandle = hAgreementHandle;
            ctx->tmpPubKey = tmpKey;
            if (pubKey != NULL) {
                ctx->publicKey = pubKey;
            }
            return CRYPT_SUCCESS;
        }
        /* Responder: nothing to do in GENKEY, EXCH does everything */
        return CRYPT_SUCCESS;
    }
    ECCrefPublicKey sdfPub = {0};
    ECCrefPrivateKey sdfPrv = {0};

    /* Use SGD_SM2_1 for signature key generation (also valid for encryption keys)
     * Note: The SDF library requires SGD_SM2_1 or SGD_SM2_3 specifically,
     * not the generic SGD_SM2 algorithm ID. */
    ret = SDF_DL_GenerateKeyPair_ECC(ctx->hSessionHandle, SGD_SM2_1, 256, &sdfPub, &sdfPrv);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        return SDFP_ERR_GEN_KEYPAIR;
    }

    /* Convert SDF types to custom types */
    EccPubKey *publicKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
    EccPrvKey *privateKey = BSL_SAL_Calloc(1u, sizeof(EccPrvKey));
    if (publicKey == NULL || privateKey == NULL) {
        BSL_SAL_Free(publicKey);
        BSL_SAL_Free(privateKey);
        (void)memset(&sdfPrv, 0, sizeof(sdfPrv));
        return CRYPT_MEM_ALLOC_FAIL;
    }
    SDFP_SM2_SdfPubKeyToEcc(&sdfPub, publicKey);
    SDFP_SM2_SdfPrvKeyToEcc(&sdfPrv, privateKey);
    (void)memset(&sdfPrv, 0, sizeof(sdfPrv));

    BSL_SAL_Free(ctx->publicKey);
    if (ctx->privateKey != NULL) {
        (void)memset(ctx->privateKey, 0, sizeof(EccPrvKey));
        BSL_SAL_Free(ctx->privateKey);
    }
    ctx->publicKey = publicKey;
    ctx->privateKey = privateKey;
    ctx->keyIndex = SDFP_INVALID_KEY_INDEX;

    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_SetPrvKeyEx(SDFP_SM2_Ctx *ctx, const BSL_Param *para)
{
    EccPrvKey *privateKey = NULL;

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
    privateKey = BSL_SAL_Calloc(1u, sizeof(EccPrvKey));
    if (privateKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    privateKey->bits = 256;
    memcpy(privateKey->K + sizeof(privateKey->K) - prv.len, prv.data, prv.len);
    if (ctx->privateKey != NULL) {
        (void)memset(ctx->privateKey, 0, sizeof(EccPrvKey));
        BSL_SAL_Free(ctx->privateKey);
    }
    ctx->privateKey = privateKey;
    ctx->keyIndex = SDFP_INVALID_KEY_INDEX;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_SetPubKeyEx(SDFP_SM2_Ctx *ctx, const BSL_Param *para)
{
    EccPubKey *publicKey = NULL;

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
    publicKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
    if (publicKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    publicKey->bits = 256;
    memcpy(publicKey->x + sizeof(publicKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
            pub.data + 1, SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(publicKey->y + sizeof(publicKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
            pub.data + 1 + SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    BSL_SAL_Free(ctx->publicKey);
    ctx->publicKey = publicKey;
    ctx->keyIndex = SDFP_INVALID_KEY_INDEX;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_GetPrvKeyEx(const SDFP_SM2_Ctx *ctx, BSL_Param *para)
{
    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_EccPrv prv = {0};
    BSL_Param *paramPrv = GetParamValue(para, CRYPT_PARAM_EC_PRVKEY, &prv.data, &(prv.len));

    if ((prv.data == NULL) || (prv.len == 0)) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->privateKey == NULL) {
        return CRYPT_ECC_PKEY_ERR_EMPTY_KEY;
    }
    if (prv.len < SM2_POINT_SINGLE_COORDINATE_LEN) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->keyIndex != SDFP_INVALID_KEY_INDEX) {
        // Internal key: no exportable private key data
        return CRYPT_ECC_PKEY_ERR_EMPTY_KEY;
    }
    memcpy(prv.data, ctx->privateKey->K + sizeof(ctx->privateKey->K) - SM2_POINT_SINGLE_COORDINATE_LEN,
        SM2_POINT_SINGLE_COORDINATE_LEN);
    paramPrv->useLen = SM2_POINT_SINGLE_COORDINATE_LEN;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_GetPubKeyEx(const SDFP_SM2_Ctx *ctx, BSL_Param *para)
{
    EccPubKey *publicKey = NULL;
    bool needFree = false;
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
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX && ctx->publicKey == NULL) {
        return CRYPT_ECC_PKEY_ERR_EMPTY_KEY;
    }
    if (pub.len < SM2_POINT_COORDINATE_LEN) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        publicKey = ctx->publicKey;
    } else {
        ECCrefPublicKey sdfPub = {0};
        ret = (ctx->keyUsage == KEY_USAGE_ENC)
            ? SDF_DL_ExportEncPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub)
            : SDF_DL_ExportSignPublicKey_ECC(ctx->hSessionHandle, ctx->keyIndex, &sdfPub);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return SDFP_ERR_EXPORT_PUB_KEY;
        }
        publicKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
        if (publicKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }
        SDFP_SM2_SdfPubKeyToEcc(&sdfPub, publicKey);
        needFree = true;
    }

    pub.data[0] = 0x04;
    memcpy(pub.data + 1,
            publicKey->x + sizeof(publicKey->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(pub.data + 1 + SM2_POINT_SINGLE_COORDINATE_LEN,
            publicKey->y + sizeof(publicKey->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
            SM2_POINT_SINGLE_COORDINATE_LEN);
    paramPub->useLen = SM2_POINT_COORDINATE_LEN;

    if (needFree) {
        BSL_SAL_Free(publicKey);
    }
    return CRYPT_SUCCESS;
}

static void CRYPT_SM2_FreeCtx(SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    BSL_SAL_FREE(ctx->userId);
    BSL_SAL_FREE(ctx->publicKey);
    if (ctx->privateKey != NULL) {
        (void)memset(ctx->privateKey, 0, sizeof(EccPrvKey));
        BSL_SAL_Free(ctx->privateKey);
        ctx->privateKey = NULL;
    }
    if (ctx->pass != NULL) {
        (void)memset(ctx->pass, 0, ctx->passLen);
        BSL_SAL_Free(ctx->pass);
    }
    BSL_SAL_FREE(ctx->tmpPubKey);
    SDFP_SM2_CleanAgreement(ctx);
    SDF_DL_CloseSession(ctx->hSessionHandle);
    BSL_SAL_FREE(ctx);
    return;
}

static SDFP_SM2_Ctx *CRYPT_SM2_DupCtx(SDFP_SM2_Ctx *ctx)
{
    int32_t ret;

    if (ctx == NULL) {
        return NULL;
    }

    SDFP_SM2_Ctx *newCtx = BSL_SAL_Calloc(1u, sizeof(SDFP_SM2_Ctx));
    if (newCtx == NULL) {
        return NULL;
    }

    GOTO_ERR_IF_SRC_NOT_NULL(newCtx->userId, ctx->userId, BSL_SAL_Dump(ctx->userId, ctx->userIdLen),
        CRYPT_MEM_ALLOC_FAIL);
    newCtx->userIdLen = ctx->userIdLen;

    if (ctx->publicKey != NULL) {
        newCtx->publicKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
        if (newCtx->publicKey == NULL) {
            goto ERR;
        }

        *(newCtx->publicKey) = *(ctx->publicKey);
    }
    if (ctx->privateKey != NULL) {
        newCtx->privateKey = BSL_SAL_Calloc(1u, sizeof(EccPrvKey));
        if (newCtx->privateKey == NULL) {
            goto ERR;
        }

        *(newCtx->privateKey) = *(ctx->privateKey);
    }
    newCtx->hDeviceHandle = ctx->hDeviceHandle;
    if (ctx->hSessionHandle != NULL) {
        ret = SDF_DL_OpenSession(newCtx->hDeviceHandle, &newCtx->hSessionHandle);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            goto ERR;
        }
    }
    newCtx->keyIndex = ctx->keyIndex;
    newCtx->keyUsage = ctx->keyUsage;

    if (ctx->pass != NULL && ctx->passLen > 0) {
        newCtx->pass = BSL_SAL_Malloc(ctx->passLen);
        if (newCtx->pass == NULL) {
            goto ERR;
        }
        memcpy(newCtx->pass, ctx->pass, ctx->passLen);
        newCtx->passLen = ctx->passLen;
    }

    newCtx->server = ctx->server;
    if (ctx->tmpPubKey != NULL) {
        newCtx->tmpPubKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
        if (newCtx->tmpPubKey == NULL) {
            goto ERR;
        }
        *(newCtx->tmpPubKey) = *(ctx->tmpPubKey);
    }
    /* hAgreementHandle is not duplicated â€” it's session-specific */

    return newCtx;
ERR:
    CRYPT_SM2_FreeCtx(newCtx);
    return NULL;
}

static int32_t CRYPT_SM2_Check(uint32_t checkType, const SDFP_SM2_Ctx *pkey1, const SDFP_SM2_Ctx *pkey2)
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

static int32_t CRYPT_SM2_Cmp(const SDFP_SM2_Ctx *a, const SDFP_SM2_Ctx *b)
{
    if (a == NULL || b == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (a->publicKey == NULL || b->publicKey == NULL) {
        return CRYPT_NULL_INPUT;
    }
    // Compare public keys.
    RETURN_RET_IF(memcmp(a->publicKey, b->publicKey, sizeof(EccPubKey)), CRYPT_ECC_KEY_PUBKEY_NOT_EQUAL);

    return CRYPT_SUCCESS;
}

uint32_t CRYPT_SM2_GetBits_ex(const SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    /* The public key contains 2 coordinates. The public key flag is 1 byte. 1 byte = 8 bits. */
    return SM2_POINT_COORDINATE_LEN * 8;
}

uint32_t CRYPT_SM2_GetSignLen_ex(const SDFP_SM2_Ctx *ctx)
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

int32_t CRYPT_SM2_GetSecBits_ex(const SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return 256 / 2;
}

static int32_t Sm2SetUserId(SDFP_SM2_Ctx *ctx, const uint8_t *val, uint32_t len)
{
    ctx->userId = BSL_SAL_Calloc(len, 1u);
    if (ctx->userId == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    memcpy(ctx->userId, val, len);
    ctx->userIdLen = len;
    return CRYPT_SUCCESS;
}

static int32_t CtrlUserId(SDFP_SM2_Ctx *ctx, const void *val, uint32_t len)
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

static int32_t CRYPT_SM2_GetLen(const SDFP_SM2_Ctx *ctx, GetLenFunc func, void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(int32_t)) {
        return CRYPT_NULL_INPUT;
    }

    *(int32_t *)val = func(ctx);
    return CRYPT_SUCCESS;
}

static int32_t SdfParamCtrl(int32_t *keyIndex, uint32_t *keyUsage,
    int32_t opt, void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(uint32_t)) {
        return -1;
    }
    switch (opt) {
        case CRYPT_CTRL_KEY_INDEX: {
            uint32_t idx = *(uint32_t *)val;
            if (idx > INT32_MAX) {
                return -1;
            }
            *keyIndex = (int32_t)idx;
            return 0;
        }
        case CRYPT_CTRL_GET_KEY_INDEX:
            *(int32_t *)val = *keyIndex;
            return 0;
        case CRYPT_CTRL_KEY_USAGE:
            *keyUsage = *(uint32_t *)val;
            return 0;
        case CRYPT_CTRL_GET_KEY_USAGE:
            *(uint32_t *)val = *keyUsage;
            return 0;
        default:
            return 1;
    }
}

static int32_t SetKeyPass(uint8_t **pass, uint32_t *passLen, const void *val, uint32_t len)
{
    if (*pass != NULL) {
        memset(*pass, 0, *passLen);
        BSL_SAL_Free(*pass);
        *pass = NULL;
        *passLen = 0;
    }

    if (val == NULL || len == 0) {
        return CRYPT_SUCCESS;  /* clear pass; internal private-key access requires setting it again */
    }
    *pass = BSL_SAL_Calloc(1u, len);
    if (*pass == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    memcpy(*pass, val, len);
    *passLen = len;
    return CRYPT_SUCCESS;
}

static int32_t SetUint32Ctrl(uint32_t *field, const void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(uint32_t)) {
        return CRYPT_INVALID_ARG;
    }
    *field = *(const uint32_t *)val;
    return CRYPT_SUCCESS;
}

/* Set ephemeral public key from uncompressed point (04 || x || y, 65 bytes) */
static int32_t SetExchTmpPubKey(EccPubKey **dst, const void *val, uint32_t len)
{
    if (val == NULL || len != SM2_POINT_COORDINATE_LEN) {
        return CRYPT_INVALID_ARG;
    }
    const uint8_t *p = (const uint8_t *)val;
    if (p[0] != 0x04) {
        return CRYPT_INVALID_ARG;
    }
    EccPubKey *tmp = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
    if (tmp == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    tmp->bits = 256;
    memcpy(tmp->x + sizeof(tmp->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
           p + 1, SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(tmp->y + sizeof(tmp->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
           p + 1 + SM2_POINT_SINGLE_COORDINATE_LEN, SM2_POINT_SINGLE_COORDINATE_LEN);
    BSL_SAL_Free(*dst);
    *dst = tmp;
    return CRYPT_SUCCESS;
}

/* Get ephemeral public key as uncompressed point (04 || x || y, 65 bytes) */
static int32_t GetExchTmpPubKey(const EccPubKey *src, void *val, uint32_t len)
{
    if (val == NULL || len < SM2_POINT_COORDINATE_LEN) {
        return CRYPT_INVALID_ARG;
    }
    if (src == NULL) {
        return CRYPT_SM2_NO_PUBKEY;
    }
    uint8_t *out = (uint8_t *)val;
    out[0] = 0x04;
    memcpy(out + 1,
           src->x + sizeof(src->x) - SM2_POINT_SINGLE_COORDINATE_LEN,
           SM2_POINT_SINGLE_COORDINATE_LEN);
    memcpy(out + 1 + SM2_POINT_SINGLE_COORDINATE_LEN,
           src->y + sizeof(src->y) - SM2_POINT_SINGLE_COORDINATE_LEN,
           SM2_POINT_SINGLE_COORDINATE_LEN);
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM2_Ctrl(SDFP_SM2_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    switch (opt) {
        case CRYPT_CTRL_GET_BITS:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetBits_ex, val, len);
        case CRYPT_CTRL_GET_SIGNLEN:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetSignLen_ex, val, len);
        case CRYPT_CTRL_GET_SECBITS:
            return CRYPT_SM2_GetLen(ctx, (GetLenFunc)CRYPT_SM2_GetSecBits_ex, val, len);
        case CRYPT_CTRL_SET_SM2_USER_ID:
            return CtrlUserId(ctx, val, len);
        case CRYPT_CTRL_KEY_INDEX:
        case CRYPT_CTRL_GET_KEY_INDEX:
        case CRYPT_CTRL_KEY_USAGE:
        case CRYPT_CTRL_GET_KEY_USAGE: {
            int32_t r = SdfParamCtrl(&ctx->keyIndex, &ctx->keyUsage, opt, val, len);
            if (r < 0) {
                return CRYPT_INVALID_ARG;
            }
            return CRYPT_SUCCESS;
        }
        case CRYPT_CTRL_KEY_PASS:
            return SetKeyPass(&ctx->pass, &ctx->passLen, val, len);
        case CRYPT_CTRL_SET_SM2_SERVER:
            return SetUint32Ctrl((uint32_t *)&ctx->server, val, len);
        case CRYPT_CTRL_EXCH_SET_TMP_PUBKEY:
            return SetExchTmpPubKey(&ctx->tmpPubKey, val, len);
        case CRYPT_CTRL_EXCH_GET_TMP_PUBKEY:
            return GetExchTmpPubKey(ctx->tmpPubKey, val, len);
        default:
            return CRYPT_SM2_ERR_UNSUPPORTED_CTRL_OPTION;
    }
}

static int32_t CRYPT_SM2_Import(SDFP_SM2_Ctx *ctx, const BSL_Param *params)
{
    if (ctx == NULL || params == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret;

    /* Check for dedicated keyIndex parameter first */
    const BSL_Param *keyIdx = BSL_PARAM_FindConstParam(params, CRYPT_CTRL_KEY_INDEX);
    if (keyIdx != NULL && keyIdx->value != NULL && keyIdx->valueLen == sizeof(uint32_t)) {
        uint32_t idx = *(const uint32_t *)keyIdx->value;
        if (idx > INT32_MAX) {
            return CRYPT_INVALID_ARG;
        }
        ctx->keyIndex = (int32_t)idx;
    }

    /* Check for key usage parameter */
    const BSL_Param *keyUsage = BSL_PARAM_FindConstParam(params, CRYPT_CTRL_KEY_USAGE);
    if (keyUsage != NULL && keyUsage->value != NULL && keyUsage->valueLen == sizeof(uint32_t)) {
        ctx->keyUsage = *(const uint32_t *)keyUsage->value;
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

static int32_t CRYPT_SM2_Export(const SDFP_SM2_Ctx *ctx, BSL_Param *params)
{
    if (ctx == NULL || params == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t index = 0;
    uint8_t prvkey[32] = {0};
    uint8_t pubkey[65] = {0};
    uint32_t keyIndex = (uint32_t)ctx->keyIndex;
    uint32_t keyUsage = ctx->keyUsage;
    CRYPT_EAL_ProcessFuncCb processCb = NULL;
    void *args = NULL;
    BSL_Param sm2Params[6] = {0};
    bool useInternal = ctx->keyIndex != SDFP_INVALID_KEY_INDEX;
    int32_t ret = CRYPT_GetPkeyProcessParams_ex(params, &processCb, &args);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    if (useInternal) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_CTRL_KEY_INDEX,
            BSL_PARAM_TYPE_UINT32, &keyIndex, sizeof(keyIndex));
        sm2Params[index].useLen = sizeof(keyIndex);
        index++;
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_CTRL_KEY_USAGE,
            BSL_PARAM_TYPE_UINT32, &keyUsage, sizeof(keyUsage));
        sm2Params[index].useLen = sizeof(keyUsage);
        index++;
    }
    if (!useInternal && ctx->privateKey != NULL) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_PARAM_EC_PRVKEY, BSL_PARAM_TYPE_OCTETS, prvkey, sizeof(prvkey));
        ret = CRYPT_SM2_GetPrvKeyEx(ctx, sm2Params);
        if (ret != CRYPT_SUCCESS) {
            goto EXIT;
        }
        sm2Params[index].valueLen = sm2Params[index].useLen;
        index++;
    }
    if (useInternal || ctx->publicKey != NULL) {
        (void)BSL_PARAM_InitValue(&sm2Params[index], CRYPT_PARAM_EC_PUBKEY, BSL_PARAM_TYPE_OCTETS,
            pubkey, sizeof(pubkey));
        ret = CRYPT_SM2_GetPubKeyEx(ctx, sm2Params);
        if (ret != CRYPT_SUCCESS) {
            goto EXIT;
        }
        sm2Params[index].valueLen = sm2Params[index].useLen;
        index++;
    }
    ret = processCb(sm2Params, args);
EXIT:
    BSL_SAL_CleanseData(prvkey, sizeof(prvkey));
    return ret;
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
