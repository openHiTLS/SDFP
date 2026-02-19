#include <string.h>
#include <stdbool.h>

#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sdf_dl.h"
#include "bsl_err.h"
#include "sdfp_errno.h"

#define SM4_BLOCK_SIZE 16
#define SM4_KEY_SIZE   16

typedef enum {
    KEY_SRC_RAW = 0,
    KEY_SRC_KEK = 1,
} SM4_KeySource;

typedef struct {
    void *hDeviceHandle;
    void *hSessionHandle;
    void *hKeyHandle;
    unsigned int sdfAlgId;
    uint8_t iv[SM4_BLOCK_SIZE];
    uint32_t ivLen;
    bool enc;
    SM4_KeySource keySource;
    uint32_t kekIndex;
} SDFP_SM4_Ctx;

static void SDFP_SM4_Clean(SDFP_SM4_Ctx *ctx)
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
    BSL_SAL_CleanseData(ctx->iv, sizeof(ctx->iv));
    ctx->ivLen = 0;
    ctx->keySource = KEY_SRC_RAW;
    ctx->kekIndex = 0;
}

static int32_t MapAlgId(int32_t algId, unsigned int *sdfAlg, bool *needIv)
{
    if (sdfAlg == NULL || needIv == NULL) {
        return CRYPT_NULL_INPUT;
    }
    switch (algId) {
        case CRYPT_CIPHER_SM4_ECB:
            *sdfAlg = SGD_SM4_ECB;
            *needIv = false;
            return CRYPT_SUCCESS;
        case CRYPT_CIPHER_SM4_CBC:
            *sdfAlg = SGD_SM4_CBC;
            *needIv = true;
            return CRYPT_SUCCESS;
        default:
            return CRYPT_EAL_ERR_ALGID;
    }
}

static void *CRYPT_SM4_NewCtx(void *prov, int32_t algId)
{
    CRYPT_EAL_ProvCtx *provCtx = (CRYPT_EAL_ProvCtx *)prov;
    unsigned int sdfAlgId;
    bool needIv;
    if (MapAlgId(algId, &sdfAlgId, &needIv) != CRYPT_SUCCESS || provCtx == NULL) {
        return NULL;
    }

    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)BSL_SAL_Calloc(1u, sizeof(SDFP_SM4_Ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->hDeviceHandle = provCtx->hDeviceHandle;
    ctx->sdfAlgId = sdfAlgId;
    ctx->keySource = KEY_SRC_RAW;
    ctx->kekIndex = 0;

    int ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &ctx->hSessionHandle);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t CRYPT_SM4_InitCtx(void *c, const uint8_t *key, uint32_t keyLen, const uint8_t *iv,
    uint32_t ivLen, BSL_Param *param, bool enc)
{
    (void)param;
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    bool needIv = (ctx != NULL && ctx->sdfAlgId == SGD_SM4_CBC);

    if (ctx == NULL || ctx->hSessionHandle == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keySource == KEY_SRC_RAW) {
        if (key == NULL || keyLen != SM4_KEY_SIZE) {
            return CRYPT_NULL_INPUT;
        }
    } else {
        /* KEY_SRC_KEK: key material either pre-generated (hKeyHandle) or wrapped key provided */
        if ((ctx->hKeyHandle == NULL) && (key == NULL || keyLen == 0)) {
            return CRYPT_NULL_INPUT;
        }
    }
    if (needIv) {
        if (iv == NULL || ivLen != SM4_BLOCK_SIZE) {
            return CRYPT_INVALID_ARG;
        }
        memcpy(ctx->iv, iv, SM4_BLOCK_SIZE);
        ctx->ivLen = SM4_BLOCK_SIZE;
    } else {
        ctx->ivLen = 0;
    }

    if (ctx->hKeyHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }

    int ret = SDR_OK;
    if (ctx->keySource == KEY_SRC_RAW) {
        ret = SDF_DL_ImportKey(ctx->hSessionHandle, (unsigned char *)key, keyLen, &ctx->hKeyHandle);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_ENCRYPT;
        }
    } else if (key != NULL && keyLen > 0) {
        if (ctx->hKeyHandle != NULL) {
            (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
            ctx->hKeyHandle = NULL;
        }
        ret = SDF_DL_ImportKeyWithKEK(ctx->hSessionHandle, SGD_SM4_ECB, ctx->kekIndex,
            (unsigned char *)key, keyLen, &ctx->hKeyHandle);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_ENCRYPT;
        }
    }

    ctx->enc = enc;
    if (enc) {
        ret = SDF_DL_EncryptInit(ctx->hSessionHandle, ctx->hKeyHandle, ctx->sdfAlgId,
            needIv ? ctx->iv : NULL, needIv ? ctx->ivLen : 0);
    } else {
        ret = SDF_DL_DecryptInit(ctx->hSessionHandle, ctx->hKeyHandle, ctx->sdfAlgId,
            needIv ? ctx->iv : NULL, needIv ? ctx->ivLen : 0);
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        SDFP_SM4_Clean(ctx);
        return SDFP_ERR_ENCRYPT;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM4_Update(void *c, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL ||
        (in == NULL && inLen != 0)) {
        return CRYPT_NULL_INPUT;
    }
    if (inLen % SM4_BLOCK_SIZE != 0) {
        return CRYPT_INVALID_ARG;
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        ret = SDF_DL_EncryptUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    } else {
        ret = SDF_DL_DecryptUpdate(ctx->hSessionHandle, (unsigned char *)in, inLen, out, &tmpLen);
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM4_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    unsigned int tmpLen = *outLen;
    int ret;
    if (ctx->enc) {
        ret = SDF_DL_EncryptFinal(ctx->hSessionHandle, out, &tmpLen);
    } else {
        ret = SDF_DL_DecryptFinal(ctx->hSessionHandle, out, &tmpLen);
    }
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM4_DeinitCtx(void *c)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    SDFP_SM4_Clean(ctx);
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM4_Ctrl(void *c, int32_t cmd, void *val, uint32_t valLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    switch (cmd) {
        case CRYPT_CTRL_GET_BLOCKSIZE:
            if (val == NULL || valLen < sizeof(uint8_t)) {
                return CRYPT_INVALID_ARG;
            }
            *(uint8_t *)val = SM4_BLOCK_SIZE;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_SET_KEK_ID:
            if (val == NULL || valLen != sizeof(uint32_t)) {
                return CRYPT_INVALID_ARG;
            }
            ctx->kekIndex = *(uint32_t *)val;
            ctx->keySource = KEY_SRC_KEK;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_GEN_DEK_WITH_KEK: {
            if (ctx->keySource != KEY_SRC_KEK) {
                return CRYPT_INVALID_ARG;
            }
            unsigned int wrapLen = valLen;
            unsigned char *wrapBuf = (unsigned char *)val;
            unsigned char tmpBuf[64];
            if (wrapBuf == NULL || wrapLen == 0) {
                wrapBuf = tmpBuf;
                wrapLen = sizeof(tmpBuf);
            }
            if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
                (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
                ctx->hKeyHandle = NULL;
            }
            int ret = SDF_DL_GenerateKeyWithKEK(ctx->hSessionHandle, 128, SGD_SM4_ECB,
                ctx->kekIndex, wrapBuf, &wrapLen, &ctx->hKeyHandle);
            if (ret != SDR_OK) {
                BSL_ERR_PUSH_ERROR(ret);
                return SDFP_ERR_ENCRYPT;
            }
            return CRYPT_SUCCESS;
        }
        case CRYPT_CTRL_SET_IV:
            if (val == NULL || valLen != SM4_BLOCK_SIZE) {
                return CRYPT_INVALID_ARG;
            }
            memcpy(ctx->iv, val, SM4_BLOCK_SIZE);
            ctx->ivLen = SM4_BLOCK_SIZE;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_GET_IV:
            if (val == NULL || valLen < SM4_BLOCK_SIZE) {
                return CRYPT_INVALID_ARG;
            }
            memcpy(val, ctx->iv, SM4_BLOCK_SIZE);
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_REINIT_STATUS: {
            if (ctx->hKeyHandle == NULL || ctx->hSessionHandle == NULL) {
                return CRYPT_INVALID_ARG;
            }
            bool needIv = (ctx->sdfAlgId == SGD_SM4_CBC);
            const uint8_t *ivBuf = NULL;
            uint32_t ivBufLen = 0;
            if (needIv) {
                if (val == NULL || valLen != SM4_BLOCK_SIZE) {
                    return CRYPT_INVALID_ARG;
                }
                ivBuf = (const uint8_t *)val;
                ivBufLen = SM4_BLOCK_SIZE;
                memcpy(ctx->iv, ivBuf, SM4_BLOCK_SIZE);
                ctx->ivLen = SM4_BLOCK_SIZE;
            } else {
                ivBuf = NULL;
                ivBufLen = 0;
            }
            int ret;
            if (ctx->enc) {
                ret = SDF_DL_EncryptInit(ctx->hSessionHandle, ctx->hKeyHandle, ctx->sdfAlgId,
                    (unsigned char *)ivBuf, ivBufLen);
            } else {
                ret = SDF_DL_DecryptInit(ctx->hSessionHandle, ctx->hKeyHandle, ctx->sdfAlgId,
                    (unsigned char *)ivBuf, ivBufLen);
            }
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

static void CRYPT_SM4_FreeCtx(void *c)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    SDFP_SM4_Clean(ctx);
    BSL_SAL_Free(ctx);
}

const CRYPT_EAL_Func g_EalCipherSm4[] = {
    {CRYPT_EAL_IMPLCIPHER_NEWCTX, (CRYPT_EAL_ImplCipherNewCtx)CRYPT_SM4_NewCtx},
    {CRYPT_EAL_IMPLCIPHER_INITCTX, (CRYPT_EAL_ImplCipherInitCtx)CRYPT_SM4_InitCtx},
    {CRYPT_EAL_IMPLCIPHER_UPDATE, (CRYPT_EAL_ImplCipherUpdate)CRYPT_SM4_Update},
    {CRYPT_EAL_IMPLCIPHER_FINAL, (CRYPT_EAL_ImplCipherFinal)CRYPT_SM4_Final},
    {CRYPT_EAL_IMPLCIPHER_DEINITCTX, (CRYPT_EAL_ImplCipherDeinitCtx)CRYPT_SM4_DeinitCtx},
    {CRYPT_EAL_IMPLCIPHER_CTRL, (CRYPT_EAL_ImplCipherCtrl)CRYPT_SM4_Ctrl},
    {CRYPT_EAL_IMPLCIPHER_FREECTX, (CRYPT_EAL_ImplCipherFreeCtx)CRYPT_SM4_FreeCtx},
    CRYPT_EAL_FUNC_END
};
