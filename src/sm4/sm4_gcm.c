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
#include <stdbool.h>

#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sdf_dl.h"
#include "sdfp_errno.h"

/* SM4-GCM standard sizes */
#define SM4_GCM_KEY_SIZE     16
#define SM4_GCM_IV_SIZE      12   /* Standard GCM nonce: 12 bytes */
#define SM4_GCM_TAG_MAX      16   /* Maximum authentication tag length */

typedef struct {
    void         *hDeviceHandle;
    void         *hSessionHandle;
    void         *hKeyHandle;

    /* IV/Nonce - buffered in InitCtx, passed to SDF_AuthEncInit/DecInit */
    uint8_t       iv[SM4_GCM_IV_SIZE];
    uint32_t      ivLen;

    /* AAD - set via CRYPT_CTRL_SET_AAD after CipherInit, before first Update/Final */
    uint8_t       *aad;
    uint32_t      aadLen;

    /* Tag:
     *   Encryption: filled by GCM_Final from SDF_AuthEncFinal, read via GET_TAG
     *   Decryption: set via CRYPT_CTRL_SET_TAG after CipherInit, before first Update/Final */
    uint8_t       tag[SM4_GCM_TAG_MAX];
    uint32_t      tagLen;   /* 0 until caller configures a tag length or tag value. */

    bool          enc;
    bool          initialized;
    bool          started;  /* SDF_DL_AuthEncInit/AuthDecInit has been called */
    bool          tagReady; /* Encryption tag is valid only after Final succeeds. */
    bool          tagSet;   /* Decryption tag must be supplied explicitly before use. */
    bool          msgLenSet;
    uint64_t      msgLen;
} SDFP_SM4_GCM_Ctx;

/* ---- Internal helpers ---- */

/* Destroy only the key handle; session and config are preserved. */
static void SDFP_SM4_GCM_CleanKey(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }
}

static void SDFP_SM4_GCM_CleanAad(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->aad != NULL) {
        BSL_SAL_CleanseData(ctx->aad, ctx->aadLen);
        BSL_SAL_Free(ctx->aad);
        ctx->aad = NULL;
    }
    ctx->aadLen = 0;
}

static void SDFP_SM4_GCM_CleanTag(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_CleanseData(ctx->tag, sizeof(ctx->tag));
    ctx->tagReady = false;
    ctx->tagSet = false;
}

static bool SDFP_SM4_GCM_IsValidTagLen(uint32_t tagLen)
{
    /* Byte lengths for 32-bit, 64-bit, and 96-128-bit tags. */
    return tagLen == 4 || tagLen == 8 || (tagLen >= 12 && tagLen <= SM4_GCM_TAG_MAX);
}

/* Full cleanup: destroy key handle + close session + reset all state. */
static void SDFP_SM4_GCM_CleanCtx(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    SDFP_SM4_GCM_CleanKey(ctx);
    if (ctx->hSessionHandle != NULL) {
        (void)SDF_DL_CloseSession(ctx->hSessionHandle);
        ctx->hSessionHandle = NULL;
    }
    SDFP_SM4_GCM_CleanAad(ctx);
    SDFP_SM4_GCM_CleanTag(ctx);
    BSL_SAL_CleanseData(ctx->iv,  sizeof(ctx->iv));
    ctx->ivLen  = 0;
    ctx->tagLen = 0;
    ctx->enc = false;
    ctx->initialized = false;
    ctx->started = false;
    ctx->msgLenSet = false;
    ctx->msgLen = 0;
}

/* ---- Provider callbacks ---- */

static void *SDFP_SM4_GCM_NewCtx(void *prov, int32_t algId)
{
    (void)algId;   /* Only CRYPT_CIPHER_SM4_GCM is registered */
    CRYPT_EAL_ProvCtx *provCtx = (CRYPT_EAL_ProvCtx *)prov;
    if (provCtx == NULL) {
        return NULL;
    }

    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)BSL_SAL_Calloc(1u, sizeof(SDFP_SM4_GCM_Ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->hDeviceHandle = provCtx->hDeviceHandle;
    ctx->tagLen = 0;

    int ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &ctx->hSessionHandle);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t SDFP_SM4_GCM_InitCtx(void *c, const uint8_t *key, uint32_t keyLen,
    const uint8_t *iv, uint32_t ivLen, BSL_Param *param, bool enc)
{
    (void)param;
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    /* IV is mandatory for GCM */
    if (iv == NULL || ivLen == 0 || ivLen > SM4_GCM_IV_SIZE) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    /* Key validation: raw SM4 key required */
    if (key == NULL || keyLen != SM4_GCM_KEY_SIZE) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    /* Destroy old key handle if re-initialising; session stays open. */
    SDFP_SM4_GCM_CleanKey(ctx);
    SDFP_SM4_GCM_CleanAad(ctx);
    SDFP_SM4_GCM_CleanTag(ctx);
    ctx->tagLen = 0;
    ctx->initialized = false;
    ctx->started = false;
    ctx->msgLenSet = false;
    ctx->msgLen = 0;

    int ret = SDF_DL_ImportKey(ctx->hSessionHandle, (unsigned char *)key, keyLen, &ctx->hKeyHandle);

    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }

    /* Buffer IV and enc flag; SDF_DL_AuthEncInit/DecInit is called lazily
     * in the first Update so that SET_AAD / SET_TAG can be called via
     * CipherCtrl after CipherInit (openHiTLS EAL requires cipher to be
     * initialised before CipherCtrl). */
    memcpy(ctx->iv, iv, ivLen);
    ctx->ivLen = ivLen;
    ctx->enc = enc;
    ctx->initialized = true;
    ctx->started = false;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_GCM_SdfInit(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx->tagLen == 0 || (!ctx->enc && !ctx->tagSet)) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (ctx->msgLen > UINT32_MAX) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    unsigned int dataLen = (unsigned int)ctx->msgLen;
    int ret;
    if (ctx->enc) {
        ret = SDF_DL_AuthEncInit(ctx->hSessionHandle, ctx->hKeyHandle, SGD_SM4_GCM,
            ctx->iv, ctx->ivLen,
            ctx->aadLen > 0 ? ctx->aad : NULL, ctx->aadLen,
            dataLen);
    } else {
        ret = SDF_DL_AuthDecInit(ctx->hSessionHandle, ctx->hKeyHandle, SGD_SM4_GCM,
            ctx->iv, ctx->ivLen,
            ctx->aadLen > 0 ? ctx->aad : NULL, ctx->aadLen,
            ctx->tag, ctx->tagLen,
            dataLen);
    }
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        SDFP_SM4_GCM_CleanKey(ctx);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    ctx->started = true;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_GCM_Update(void *c, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL ||
        (in == NULL && inLen != 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (!ctx->initialized || ctx->hKeyHandle == NULL) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    /* Lazy SDF init on first Update */
    if (!ctx->started) {
        if (!ctx->msgLenSet) {
            ctx->msgLen = inLen;
        }
        int32_t initRet = SDFP_SM4_GCM_SdfInit(ctx);
        if (initRet != CRYPT_SUCCESS) {
            return initRet;
        }
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        ret = SDF_DL_AuthEncUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    } else {
        ret = SDF_DL_AuthDecUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    }
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_GCM_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (!ctx->initialized || ctx->hKeyHandle == NULL) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    /* Lazy init in case Update was never called (empty plaintext) */
    if (!ctx->started) {
        int32_t initRet = SDFP_SM4_GCM_SdfInit(ctx);
        if (initRet != CRYPT_SUCCESS) {
            return initRet;
        }
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        uint8_t lastBuf[1];
        uint8_t *lastOut = out;
        unsigned int lastLen = tmpLen;
        unsigned int tagOutLen = ctx->tagLen;
        if (lastLen == 0) {
            lastOut = lastBuf;
            lastLen = sizeof(lastBuf);
        }
        SDFP_SM4_GCM_CleanTag(ctx);
        ret = SDF_DL_AuthEncFinal(ctx->hSessionHandle, lastOut, &lastLen, ctx->tag, &tagOutLen);
        if (ret == SDR_OK) {
            if (tagOutLen != ctx->tagLen) {
                SDFP_LOG(SDFP_ERR_ENCRYPT);
                SDFP_SM4_GCM_CleanTag(ctx);
                return SDFP_ERR_ENCRYPT;
            }
            if (lastOut != out && lastLen != 0) {
                SDFP_LOG(SDFP_ERR_ENCRYPT);
                SDFP_SM4_GCM_CleanTag(ctx);
                return SDFP_ERR_ENCRYPT;
            }
            tmpLen = (lastOut == out) ? lastLen : 0;
            ctx->tagReady = true;
        } else {
            SDFP_SM4_GCM_CleanTag(ctx);
        }
    } else {
        ret = SDF_DL_AuthDecFinal(ctx->hSessionHandle, out, &tmpLen);
        /* SDF device verifies the tag during DecFinal; error = tag mismatch or device error. */
    }
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_GCM_DeinitCtx(void *c)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    SDFP_SM4_GCM_CleanKey(ctx);
    if (ctx != NULL) {
        SDFP_SM4_GCM_CleanAad(ctx);
        SDFP_SM4_GCM_CleanTag(ctx);
        BSL_SAL_CleanseData(ctx->iv, sizeof(ctx->iv));
        ctx->ivLen = 0;
        ctx->tagLen = 0;
        ctx->enc = false;
        ctx->initialized = false;
        ctx->started = false;
        ctx->msgLenSet = false;
        ctx->msgLen = 0;
    }
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_GCM_Ctrl(void *c, int32_t cmd, void *val, uint32_t valLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (cmd) {
        case CRYPT_CTRL_GET_BLOCKSIZE:
            /* GCM is a stream mode: block size exposed as 1 byte */
            if (val == NULL || valLen < sizeof(uint8_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            *(uint8_t *)val = 1;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_AAD:
            /* Must be called after InitCtx and before first Update/Final. */
            if (!ctx->initialized || ctx->started || (val == NULL && valLen != 0)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            if (valLen == 0) {
                SDFP_SM4_GCM_CleanAad(ctx);
                return CRYPT_SUCCESS;
            }
            uint8_t *aad = (uint8_t *)BSL_SAL_Calloc(1u, valLen);
            if (aad == NULL) {
                SDFP_LOG(CRYPT_MEM_ALLOC_FAIL);
                return CRYPT_MEM_ALLOC_FAIL;
            }
            memcpy(aad, val, valLen);
            SDFP_SM4_GCM_CleanAad(ctx);
            ctx->aad = aad;
            ctx->aadLen = valLen;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_MSGLEN:
            if (!ctx->initialized || ctx->started || val == NULL || valLen != sizeof(uint64_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            ctx->msgLen = *(uint64_t *)val;
            ctx->msgLenSet = true;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_GET_TAG:
            /* Return the authentication tag computed by SDF device. */
            if (val == NULL || valLen < ctx->tagLen || !ctx->enc || !ctx->tagReady || ctx->tagLen == 0) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            memcpy(val, ctx->tag, ctx->tagLen);
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_TAGLEN:
            if (!ctx->initialized || ctx->started || val == NULL || valLen != sizeof(uint32_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            uint32_t reqLen = *(uint32_t *)val;
            if (!SDFP_SM4_GCM_IsValidTagLen(reqLen)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            if ((ctx->tagReady || ctx->tagSet) && reqLen != ctx->tagLen) {
                SDFP_SM4_GCM_CleanTag(ctx);
            }
            ctx->tagLen = reqLen;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_TAG:
            if (!ctx->initialized || ctx->enc || ctx->started || val == NULL || !SDFP_SM4_GCM_IsValidTagLen(valLen)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            SDFP_SM4_GCM_CleanTag(ctx);
            memcpy(ctx->tag, val, valLen);
            ctx->tagLen = valLen;
            ctx->tagSet = true;
            return CRYPT_SUCCESS;
        default:
            SDFP_LOG(CRYPT_EAL_CIPHER_CTRL_ERROR);
            return CRYPT_EAL_CIPHER_CTRL_ERROR;
    }
}

static void SDFP_SM4_GCM_FreeCtx(void *c)
{
    SDFP_SM4_GCM_CleanCtx((SDFP_SM4_GCM_Ctx *)c);
    BSL_SAL_Free(c);
}

const CRYPT_EAL_Func g_EalCipherSm4Gcm[] = {
    {CRYPT_EAL_IMPLCIPHER_NEWCTX,    (CRYPT_EAL_ImplCipherNewCtx)SDFP_SM4_GCM_NewCtx},
    {CRYPT_EAL_IMPLCIPHER_INITCTX,   (CRYPT_EAL_ImplCipherInitCtx)SDFP_SM4_GCM_InitCtx},
    {CRYPT_EAL_IMPLCIPHER_UPDATE,    (CRYPT_EAL_ImplCipherUpdate)SDFP_SM4_GCM_Update},
    {CRYPT_EAL_IMPLCIPHER_FINAL,     (CRYPT_EAL_ImplCipherFinal)SDFP_SM4_GCM_Final},
    {CRYPT_EAL_IMPLCIPHER_DEINITCTX, (CRYPT_EAL_ImplCipherDeinitCtx)SDFP_SM4_GCM_DeinitCtx},
    {CRYPT_EAL_IMPLCIPHER_CTRL,      (CRYPT_EAL_ImplCipherCtrl)SDFP_SM4_GCM_Ctrl},
    {CRYPT_EAL_IMPLCIPHER_FREECTX,   (CRYPT_EAL_ImplCipherFreeCtx)SDFP_SM4_GCM_FreeCtx},
    CRYPT_EAL_FUNC_END
};
