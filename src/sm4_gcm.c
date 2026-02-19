#include <string.h>
#include <stdbool.h>

#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sdf_dl.h"
#include "bsl_err.h"
#include "sdfp_errno.h"

/* SM4-GCM standard sizes */
#define SM4_GCM_KEY_SIZE     16
#define SM4_GCM_IV_SIZE      12   /* Standard GCM nonce: 12 bytes */
#define SM4_GCM_TAG_MAX      16   /* Maximum tag length */
#define SM4_GCM_AAD_MAX     512   /* Maximum AAD buffer size */

/* SM4-GCM SDF algorithm identifier (vendor-specific, confirm with device SDK) */
#ifndef SGD_SM4_GCM
#define SGD_SM4_GCM          0x00002014U
#endif

typedef enum {
    GCM_KEY_SRC_RAW = 0,   /* Key provided as raw bytes via InitCtx */
    GCM_KEY_SRC_KEK = 1,   /* Key generated/imported via KEK */
} GCM_KeySource;

typedef struct {
    void         *hDeviceHandle;
    void         *hSessionHandle;
    void         *hKeyHandle;
    GCM_KeySource keySource;
    uint32_t      kekIndex;

    /* IV/Nonce - buffered in InitCtx, passed to SDF_AuthEncInit/DecInit */
    uint8_t       iv[SM4_GCM_IV_SIZE];
    uint32_t      ivLen;

    /* AAD - set via CRYPT_CTRL_SET_AAD before InitCtx */
    uint8_t       aad[SM4_GCM_AAD_MAX];
    uint32_t      aadLen;

    /* Tag:
     *   Encryption: filled by GCM_Final from SDF_AuthEncFinal, read via GET_TAG
     *   Decryption: set via CRYPT_CTRL_SM4_SET_TAG before InitCtx, passed to SDF_AuthDecInit */
    uint8_t       tag[SM4_GCM_TAG_MAX];
    uint32_t      tagLen;   /* defaults to SM4_GCM_TAG_MAX */

    bool          enc;
} SDFP_SM4_GCM_Ctx;

/* ---- Internal helpers ---- */

static void GCM_CleanCtx(SDFP_SM4_GCM_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }
    if (ctx->hSessionHandle != NULL) {
        (void)SDF_DL_CloseSession(ctx->hSessionHandle);
        ctx->hSessionHandle = NULL;
    }
    BSL_SAL_CleanseData(ctx->iv,  sizeof(ctx->iv));
    BSL_SAL_CleanseData(ctx->aad, sizeof(ctx->aad));
    BSL_SAL_CleanseData(ctx->tag, sizeof(ctx->tag));
    ctx->ivLen  = 0;
    ctx->aadLen = 0;
    ctx->tagLen = SM4_GCM_TAG_MAX;
}

/* ---- Provider callbacks ---- */

static void *GCM_NewCtx(void *prov, int32_t algId)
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
    ctx->tagLen  = SM4_GCM_TAG_MAX;
    ctx->kekIndex = 0;
    ctx->keySource = GCM_KEY_SRC_RAW;

    int ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &ctx->hSessionHandle);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t GCM_InitCtx(void *c, const uint8_t *key, uint32_t keyLen,
    const uint8_t *iv, uint32_t ivLen, BSL_Param *param, bool enc)
{
    (void)param;
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL) {
        return CRYPT_NULL_INPUT;
    }

    /* IV is mandatory for GCM */
    if (iv == NULL || ivLen == 0 || ivLen > SM4_GCM_IV_SIZE) {
        return CRYPT_INVALID_ARG;
    }

    /* Key validation */
    if (ctx->keySource == GCM_KEY_SRC_RAW) {
        if (key == NULL || keyLen != SM4_GCM_KEY_SIZE) {
            return CRYPT_NULL_INPUT;
        }
    } else {
        /* KEK path: hKeyHandle must already be set, or a wrapped key blob is supplied */
        if (ctx->hKeyHandle == NULL && (key == NULL || keyLen == 0)) {
            return CRYPT_NULL_INPUT;
        }
    }

    /* Decryption: tag must have been set beforehand via CRYPT_CTRL_SM4_SET_TAG */
    if (!enc && ctx->tagLen == 0) {
        return CRYPT_INVALID_ARG;
    }

    /* Destroy old key handle if re-initialising */
    if (ctx->hKeyHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }

    int ret = SDR_OK;
    if (ctx->keySource == GCM_KEY_SRC_RAW) {
        ret = SDF_DL_ImportKey(ctx->hSessionHandle, (unsigned char *)key, keyLen, &ctx->hKeyHandle);
    } else if (key != NULL && keyLen > 0) {
        /* Wrapped key blob provided - import via KEK */
        ret = SDF_DL_ImportKeyWithKEK(ctx->hSessionHandle, SGD_SM4_GCM, ctx->kekIndex,
            (unsigned char *)key, keyLen, &ctx->hKeyHandle);
    }
    /* else: hKeyHandle is already set by GEN_KEY ctrl, use it directly */

    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_ENCRYPT;
    }

    /* Buffer IV */
    memcpy(ctx->iv, iv, ivLen);
    ctx->ivLen = ivLen;
    ctx->enc   = enc;

    /* Call SDF AuthEnc/Dec Init directly */
    if (enc) {
        ret = SDF_DL_AuthEncInit(ctx->hSessionHandle, ctx->hKeyHandle, SGD_SM4_GCM,
            ctx->iv, ctx->ivLen,
            ctx->aadLen > 0 ? ctx->aad : NULL, ctx->aadLen,
            0 /* uiDataLen: 0 = streaming, device must support */);
    } else {
        ret = SDF_DL_AuthDecInit(ctx->hSessionHandle, ctx->hKeyHandle, SGD_SM4_GCM,
            ctx->iv, ctx->ivLen,
            ctx->aadLen > 0 ? ctx->aad : NULL, ctx->aadLen,
            ctx->tag, ctx->tagLen,
            0 /* uiDataLen */);
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
        return SDFP_ERR_ENCRYPT;
    }
    return CRYPT_SUCCESS;
}

static int32_t GCM_Update(void *c, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL ||
        (in == NULL && inLen != 0)) {
        return CRYPT_NULL_INPUT;
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        ret = SDF_DL_AuthEncUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    } else {
        ret = SDF_DL_AuthDecUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t GCM_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        unsigned int tagOutLen = SM4_GCM_TAG_MAX;
        ret = SDF_DL_AuthEncFinal(ctx->hSessionHandle, out, &tmpLen, ctx->tag, &tagOutLen);
        if (ret == SDR_OK) {
            ctx->tagLen = tagOutLen;
        }
    } else {
        ret = SDF_DL_AuthDecFinal(ctx->hSessionHandle, out, &tmpLen);
        /* On decryption, the SDF device verifies the tag internally during DecInit/DecFinal.
         * If the tag doesn't match, the device returns an error here. */
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t GCM_DeinitCtx(void *c)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL) {
        return CRYPT_SUCCESS;
    }
    if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }
    BSL_SAL_CleanseData(ctx->iv,  sizeof(ctx->iv));
    BSL_SAL_CleanseData(ctx->aad, sizeof(ctx->aad));
    BSL_SAL_CleanseData(ctx->tag, sizeof(ctx->tag));
    ctx->ivLen  = 0;
    ctx->aadLen = 0;
    ctx->tagLen = SM4_GCM_TAG_MAX;
    return CRYPT_SUCCESS;
}

static int32_t GCM_Ctrl(void *c, int32_t cmd, void *val, uint32_t valLen)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    switch (cmd) {
        case CRYPT_CTRL_GET_BLOCKSIZE:
            /* GCM is a stream mode: block size exposed as 1 byte */
            if (val == NULL || valLen < sizeof(uint8_t)) {
                return CRYPT_INVALID_ARG;
            }
            *(uint8_t *)val = 1;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_AAD:
            /* Must be called before InitCtx */
            if (val == NULL && valLen != 0) {
                return CRYPT_INVALID_ARG;
            }
            if (valLen > SM4_GCM_AAD_MAX) {
                return CRYPT_INVALID_ARG;
            }
            if (val != NULL && valLen > 0) {
                memcpy(ctx->aad, val, valLen);
            }
            ctx->aadLen = valLen;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_GET_TAG:
            /* Must be called after encryption Final */
            if (val == NULL || valLen < ctx->tagLen) {
                return CRYPT_INVALID_ARG;
            }
            memcpy(val, ctx->tag, ctx->tagLen);
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_TAGLEN:
            if (val == NULL || valLen != sizeof(uint32_t)) {
                return CRYPT_INVALID_ARG;
            }
            {
                uint32_t reqLen = *(uint32_t *)val;
                if (reqLen == 0 || reqLen > SM4_GCM_TAG_MAX) {
                    return CRYPT_INVALID_ARG;
                }
                ctx->tagLen = reqLen;
            }
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_TAG:
            /* Set expected tag for decryption - must be called before InitCtx */
            if (val == NULL || valLen == 0 || valLen > SM4_GCM_TAG_MAX) {
                return CRYPT_INVALID_ARG;
            }
            memcpy(ctx->tag, val, valLen);
            ctx->tagLen = valLen;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_SET_KEK_ID:
            if (val == NULL || valLen != sizeof(uint32_t)) {
                return CRYPT_INVALID_ARG;
            }
            ctx->kekIndex  = *(uint32_t *)val;
            ctx->keySource = GCM_KEY_SRC_KEK;
            return CRYPT_SUCCESS;

        case CRYPT_CTRL_GEN_DEK_WITH_KEK: {
            if (ctx->keySource != GCM_KEY_SRC_KEK) {
                return CRYPT_INVALID_ARG;
            }
            if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
                (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
                ctx->hKeyHandle = NULL;
            }
            unsigned char tmpBuf[64];
            unsigned int  wrapLen = (val != NULL && valLen > 0) ? valLen : sizeof(tmpBuf);
            unsigned char *wrapBuf = (val != NULL && valLen > 0) ? (unsigned char *)val : tmpBuf;
            int ret = SDF_DL_GenerateKeyWithKEK(ctx->hSessionHandle, 128, SGD_SM4_GCM,
                ctx->kekIndex, wrapBuf, &wrapLen, &ctx->hKeyHandle);
            if (ret != SDR_OK) {
                BSL_ERR_PUSH_ERROR(ret);
                return SDFP_ERR_ENCRYPT;
            }
            return CRYPT_SUCCESS;
        }

        default:
            return CRYPT_EAL_CIPHER_CTRL_ERROR;
    }
}

static void GCM_FreeCtx(void *c)
{
    SDFP_SM4_GCM_Ctx *ctx = (SDFP_SM4_GCM_Ctx *)c;
    GCM_CleanCtx(ctx);
    BSL_SAL_Free(ctx);
}

const CRYPT_EAL_Func g_EalCipherSm4Gcm[] = {
    {CRYPT_EAL_IMPLCIPHER_NEWCTX,    (CRYPT_EAL_ImplCipherNewCtx)GCM_NewCtx},
    {CRYPT_EAL_IMPLCIPHER_INITCTX,   (CRYPT_EAL_ImplCipherInitCtx)GCM_InitCtx},
    {CRYPT_EAL_IMPLCIPHER_UPDATE,    (CRYPT_EAL_ImplCipherUpdate)GCM_Update},
    {CRYPT_EAL_IMPLCIPHER_FINAL,     (CRYPT_EAL_ImplCipherFinal)GCM_Final},
    {CRYPT_EAL_IMPLCIPHER_DEINITCTX, (CRYPT_EAL_ImplCipherDeinitCtx)GCM_DeinitCtx},
    {CRYPT_EAL_IMPLCIPHER_CTRL,      (CRYPT_EAL_ImplCipherCtrl)GCM_Ctrl},
    {CRYPT_EAL_IMPLCIPHER_FREECTX,   (CRYPT_EAL_ImplCipherFreeCtx)GCM_FreeCtx},
    CRYPT_EAL_FUNC_END
};
