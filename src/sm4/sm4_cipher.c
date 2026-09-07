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

#define SM4_BLOCK_SIZE 16
#define SM4_KEY_SIZE   16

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
    uint8_t *kekPass;
    uint32_t kekPassLen;
    bool preserveKeyOnDeinit;
    bool deferredKekInit;
} SDFP_SM4_Ctx;

/* Destroy only the key handle; session and configuration are preserved. */
static void SDFP_SM4_CleanKey(SDFP_SM4_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
        (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
        ctx->hKeyHandle = NULL;
    }
}

/* Full cleanup: destroy key handle + close session + reset all state. */
static void SDFP_SM4_CleanCtx(SDFP_SM4_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    SDFP_SM4_CleanKey(ctx);
    if (ctx->hSessionHandle != NULL) {
        (void)SDF_DL_CloseSession(ctx->hSessionHandle);
        ctx->hSessionHandle = NULL;
    }
    BSL_SAL_CleanseData(ctx->iv, sizeof(ctx->iv));
    if (ctx->kekPass != NULL) {
        BSL_SAL_CleanseData(ctx->kekPass, ctx->kekPassLen);
        BSL_SAL_Free(ctx->kekPass);
        ctx->kekPass = NULL;
    }
    ctx->ivLen = 0;
    ctx->keySource = KEY_SRC_RAW;
    ctx->kekIndex = 0;
    ctx->kekPassLen = 0;
    ctx->preserveKeyOnDeinit = false;
    ctx->deferredKekInit = false;
}

static int32_t SDFP_SM4_MapAlgId(int32_t algId, unsigned int *sdfAlg, bool *needIv)
{
    if (sdfAlg == NULL || needIv == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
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
            SDFP_LOG(CRYPT_EAL_ERR_ALGID);
            return CRYPT_EAL_ERR_ALGID;
    }
}

static void *SDFP_SM4_NewCtx(void *prov, int32_t algId)
{
    CRYPT_EAL_ProvCtx *provCtx = (CRYPT_EAL_ProvCtx *)prov;
    unsigned int sdfAlgId;
    bool needIv;
    if (SDFP_SM4_MapAlgId(algId, &sdfAlgId, &needIv) != CRYPT_SUCCESS || provCtx == NULL) {
        return NULL;
    }

    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)BSL_SAL_Calloc(1u, sizeof(SDFP_SM4_Ctx));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->hDeviceHandle = provCtx->hDeviceHandle;
    ctx->sdfAlgId = sdfAlgId;
    ctx->keySource = (provCtx->sm4KeyIndex != 0) ? KEY_SRC_KEK : KEY_SRC_RAW;
    ctx->kekIndex = provCtx->sm4KeyIndex;
    if (provCtx->sm4Pass != NULL && provCtx->sm4PassLen > 0) {
        ctx->kekPass = BSL_SAL_Malloc(provCtx->sm4PassLen);
        if (ctx->kekPass == NULL) {
            BSL_SAL_Free(ctx);
            return NULL;
        }
        memcpy(ctx->kekPass, provCtx->sm4Pass, provCtx->sm4PassLen);
        ctx->kekPassLen = provCtx->sm4PassLen;
    }

    int ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &ctx->hSessionHandle);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        SDFP_SM4_CleanCtx(ctx);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    return ctx;
}

static int32_t SDFP_SM4_GetKekAccess(SDFP_SM4_Ctx *ctx, void *session, bool *accessGranted)
{
    if (accessGranted == NULL) {
        return CRYPT_NULL_INPUT;
    }
    *accessGranted = false;
    if (ctx->kekPass == NULL || ctx->kekPassLen == 0) {
        return CRYPT_SUCCESS;
    }
    int ret = SDF_DL_GetKEKAccessRight(session, ctx->kekIndex, ctx->kekPass, ctx->kekPassLen);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_GET_KEK_ACCESS;
    }
    *accessGranted = true;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_ReleaseKekAccess(SDFP_SM4_Ctx *ctx, void *session, bool accessGranted)
{
    if (!accessGranted) {
        return CRYPT_SUCCESS;
    }
    int ret = SDF_DL_ReleaseKEKAccessRight(session, ctx->kekIndex);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_RELEASE_KEK_ACCESS;
    }
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_InitCtx(void *c, const uint8_t *key, uint32_t keyLen, const uint8_t *iv,
    uint32_t ivLen, BSL_Param *param, bool enc)
{
    (void)param;
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    bool needIv = (ctx->sdfAlgId == SGD_SM4_CBC);

    /*
     * Session is held for the ctx lifetime (Method A).
     * It is opened in NewCtx and closed only in FreeCtx.
     */
    if (ctx->hSessionHandle == NULL) {
        SDFP_LOG(SDFP_ERR_OPEN_SESSION);
        return SDFP_ERR_OPEN_SESSION; /* Should never happen under normal use */
    }

    if (needIv) {
        if (iv == NULL || ivLen != SM4_BLOCK_SIZE) {
            SDFP_LOG(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        memcpy(ctx->iv, iv, SM4_BLOCK_SIZE);
        ctx->ivLen = SM4_BLOCK_SIZE;
    } else {
        ctx->ivLen = 0;
    }

    bool useExistingKekHandle = (ctx->keySource == KEY_SRC_KEK && ctx->hKeyHandle != NULL &&
        (key == NULL || keyLen == 0));
    if (ctx->keySource == KEY_SRC_KEK && ctx->hKeyHandle == NULL && (key == NULL || keyLen == 0)) {
        ctx->enc = enc;
        ctx->deferredKekInit = true;
        return CRYPT_SUCCESS;
    }
    if (ctx->keySource == KEY_SRC_RAW) {
        if (key == NULL || keyLen != SM4_KEY_SIZE) {
            SDFP_LOG(CRYPT_NULL_INPUT);
            return CRYPT_NULL_INPUT;
        }
    } else if (!useExistingKekHandle && (ctx->hKeyHandle == NULL) && (key == NULL || keyLen == 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    if (!useExistingKekHandle) {
        SDFP_SM4_CleanKey(ctx);
    }

    int ret = SDR_OK;
    if (ctx->keySource == KEY_SRC_RAW) {
        ret = SDF_DL_ImportKey(ctx->hSessionHandle, (unsigned char *)key, keyLen, &ctx->hKeyHandle);
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
        }
    } else if (key != NULL && keyLen > 0) {
        /* Wrapped key blob provided - import via KEK */
        bool accessGranted = false;
        int32_t accessRet = SDFP_SM4_GetKekAccess(ctx, ctx->hSessionHandle, &accessGranted);
        if (accessRet != CRYPT_SUCCESS) {
            return accessRet;
        }
        ret = SDF_DL_ImportKeyWithKEK(ctx->hSessionHandle, SGD_SM4_ECB, ctx->kekIndex,
            (unsigned char *)key, keyLen, &ctx->hKeyHandle);
        accessRet = SDFP_SM4_ReleaseKekAccess(ctx, ctx->hSessionHandle, accessGranted);
        if (accessRet != CRYPT_SUCCESS) {
            SDFP_SM4_CleanKey(ctx);
            return accessRet;
        }
        if (ret != SDR_OK) {
            SDFP_LOG(ret);
            return enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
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
        SDFP_LOG(ret);
        /* Only destroy key handle; keep session alive (Method A). */
        SDFP_SM4_CleanKey(ctx);
        return enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    ctx->deferredKekInit = false;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_Update(void *c, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || ctx->deferredKekInit ||
        ctx->hKeyHandle == NULL || out == NULL || outLen == NULL ||
        (in == NULL && inLen != 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (inLen % SM4_BLOCK_SIZE != 0) {
        SDFP_LOG(CRYPT_INVALID_ARG);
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
        SDFP_LOG(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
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
        SDFP_LOG(ret);
        return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_DeinitCtx(void *c)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx != NULL && ctx->preserveKeyOnDeinit) {
        ctx->preserveKeyOnDeinit = false;
        ctx->deferredKekInit = false;
        return CRYPT_SUCCESS;
    }
    /* Method A: only destroy key handle; session + KEK config preserved. */
    SDFP_SM4_CleanKey(ctx);
    if (ctx != NULL) {
        ctx->deferredKekInit = false;
    }
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM4_Ctrl(void *c, int32_t cmd, void *val, uint32_t valLen)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    if (ctx == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (cmd) {
        case CRYPT_CTRL_GET_BLOCKSIZE:
            if (val == NULL || valLen < sizeof(uint8_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            *(uint8_t *)val = SM4_BLOCK_SIZE;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_SET_PADDING: {
            if (val == NULL || valLen != sizeof(int32_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            if (*(int32_t *)val != CRYPT_PADDING_NONE) {
                SDFP_LOG(CRYPT_EAL_PADDING_NOT_SUPPORT);
                return CRYPT_EAL_PADDING_NOT_SUPPORT;
            }
            return CRYPT_SUCCESS;
        }
        case CRYPT_CTRL_GET_PADDING:
            if (val == NULL || valLen != sizeof(int32_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            *(int32_t *)val = CRYPT_PADDING_NONE;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_SET_KEK_ID: {
            if (val == NULL || valLen != sizeof(uint32_t)) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            uint32_t kekIndex = *(uint32_t *)val;
            if (kekIndex == 0) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            ctx->kekIndex = kekIndex;
            ctx->keySource = KEY_SRC_KEK;
            return CRYPT_SUCCESS;
        }
        case CRYPT_CTRL_GEN_DEK_WITH_KEK: {
            if (ctx->keySource != KEY_SRC_KEK) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            /* Destroy any stale key handle on the current session */
            if (ctx->hKeyHandle != NULL && ctx->hSessionHandle != NULL) {
                (void)SDF_DL_DestroyKey(ctx->hSessionHandle, ctx->hKeyHandle);
                ctx->hKeyHandle = NULL;
            }
            unsigned int wrapCap = (val != NULL && valLen > 0) ? valLen : 64u;
            unsigned int wrapLen = wrapCap;
            unsigned char *wrapBuf = BSL_SAL_Calloc(1u, wrapCap);
            if (wrapBuf == NULL) {
                SDFP_LOG(CRYPT_MEM_ALLOC_FAIL);
                return CRYPT_MEM_ALLOC_FAIL;
            }

            /*
             * Use a temporary dedicated session for GenerateKeyWithKEK.
             * This avoids conflicts when the current session is in
             * EncryptInit state (e.g., after a dummy Init call).
             */
            void *hTmpSession = NULL;
            void *hTmpKey = NULL;
            int32_t result = CRYPT_SUCCESS;
            int ret = SDF_DL_OpenSession(ctx->hDeviceHandle, &hTmpSession);
            if (ret != SDR_OK) {
                SDFP_LOG(ret);
                result = SDFP_ERR_OPEN_SESSION;
                goto GEN_DEK_EXIT;
            }
            bool tmpAccessGranted = false;
            int32_t accessRet = SDFP_SM4_GetKekAccess(ctx, hTmpSession, &tmpAccessGranted);
            if (accessRet != CRYPT_SUCCESS) {
                result = accessRet;
                goto GEN_DEK_EXIT;
            }
            ret = SDF_DL_GenerateKeyWithKEK(hTmpSession, 128, SGD_SM4_ECB,
                ctx->kekIndex, wrapBuf, &wrapLen, &hTmpKey);
            accessRet = SDFP_SM4_ReleaseKekAccess(ctx, hTmpSession, tmpAccessGranted);
            if (hTmpKey != NULL) {
                (void)SDF_DL_DestroyKey(hTmpSession, hTmpKey);
                hTmpKey = NULL;
            }
            (void)SDF_DL_CloseSession(hTmpSession);
            hTmpSession = NULL;
            if (accessRet != CRYPT_SUCCESS) {
                result = accessRet;
                goto GEN_DEK_EXIT;
            }
            if (ret != SDR_OK) {
                SDFP_LOG(ret);
                result = SDFP_ERR_ENCRYPT;
                goto GEN_DEK_EXIT;
            }
            /*
             * Re-import the wrapped blob into the main session so the
             * key handle is bound to ctx->hSessionHandle for later use.
             */
            bool mainAccessGranted = false;
            accessRet = SDFP_SM4_GetKekAccess(ctx, ctx->hSessionHandle, &mainAccessGranted);
            if (accessRet != CRYPT_SUCCESS) {
                result = accessRet;
                goto GEN_DEK_EXIT;
            }
            ret = SDF_DL_ImportKeyWithKEK(ctx->hSessionHandle, SGD_SM4_ECB,
                ctx->kekIndex, wrapBuf, wrapLen, &ctx->hKeyHandle);
            accessRet = SDFP_SM4_ReleaseKekAccess(ctx, ctx->hSessionHandle, mainAccessGranted);
            if (accessRet != CRYPT_SUCCESS) {
                SDFP_SM4_CleanKey(ctx);
                result = accessRet;
                goto GEN_DEK_EXIT;
            }
            if (ret != SDR_OK) {
                SDFP_LOG(ret);
                result = SDFP_ERR_ENCRYPT;
                goto GEN_DEK_EXIT;
            }
            if (val != NULL && valLen > 0) {
                if (wrapLen > valLen) {
                    SDFP_LOG(CRYPT_INVALID_ARG);
                    SDFP_SM4_CleanKey(ctx);
                    result = CRYPT_INVALID_ARG;
                    goto GEN_DEK_EXIT;
                }
                memcpy(val, wrapBuf, wrapLen);
            }
            ctx->preserveKeyOnDeinit = true;
            ctx->deferredKekInit = false;
GEN_DEK_EXIT:
            if (hTmpKey != NULL && hTmpSession != NULL) {
                (void)SDF_DL_DestroyKey(hTmpSession, hTmpKey);
            }
            if (hTmpSession != NULL) {
                (void)SDF_DL_CloseSession(hTmpSession);
            }
            BSL_SAL_CleanseData(wrapBuf, wrapCap);
            BSL_SAL_Free(wrapBuf);
            return result;
        }
        case CRYPT_CTRL_SET_IV:
            if (val == NULL || valLen != SM4_BLOCK_SIZE) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            memcpy(ctx->iv, val, SM4_BLOCK_SIZE);
            ctx->ivLen = SM4_BLOCK_SIZE;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_GET_IV:
            if (val == NULL || valLen < SM4_BLOCK_SIZE) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            memcpy(val, ctx->iv, SM4_BLOCK_SIZE);
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_REINIT_STATUS: {
            if (ctx->hKeyHandle == NULL || ctx->hSessionHandle == NULL) {
                SDFP_LOG(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            bool needIv = (ctx->sdfAlgId == SGD_SM4_CBC);
            const uint8_t *ivBuf = NULL;
            uint32_t ivBufLen = 0;
            if (needIv) {
                if (val == NULL || valLen != SM4_BLOCK_SIZE) {
                    SDFP_LOG(CRYPT_INVALID_ARG);
                    return CRYPT_INVALID_ARG;
                }
                ivBuf = (const uint8_t *)val;
                ivBufLen = SM4_BLOCK_SIZE;
                memcpy(ctx->iv, ivBuf, SM4_BLOCK_SIZE);
                ctx->ivLen = SM4_BLOCK_SIZE;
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
                SDFP_LOG(ret);
                return ctx->enc ? SDFP_ERR_ENCRYPT : SDFP_ERR_DECRYPT;
            }
            return CRYPT_SUCCESS;
        }
        default:
            SDFP_LOG(CRYPT_EAL_CIPHER_CTRL_ERROR);
            return CRYPT_EAL_CIPHER_CTRL_ERROR;
    }
}

static void SDFP_SM4_FreeCtx(void *c)
{
    SDFP_SM4_Ctx *ctx = (SDFP_SM4_Ctx *)c;
    SDFP_SM4_CleanCtx(ctx);
    BSL_SAL_Free(ctx);
}

const CRYPT_EAL_Func g_EalCipherSm4[] = {
    {CRYPT_EAL_IMPLCIPHER_NEWCTX, (CRYPT_EAL_ImplCipherNewCtx)SDFP_SM4_NewCtx},
    {CRYPT_EAL_IMPLCIPHER_INITCTX, (CRYPT_EAL_ImplCipherInitCtx)SDFP_SM4_InitCtx},
    {CRYPT_EAL_IMPLCIPHER_UPDATE, (CRYPT_EAL_ImplCipherUpdate)SDFP_SM4_Update},
    {CRYPT_EAL_IMPLCIPHER_FINAL, (CRYPT_EAL_ImplCipherFinal)SDFP_SM4_Final},
    {CRYPT_EAL_IMPLCIPHER_DEINITCTX, (CRYPT_EAL_ImplCipherDeinitCtx)SDFP_SM4_DeinitCtx},
    {CRYPT_EAL_IMPLCIPHER_CTRL, (CRYPT_EAL_ImplCipherCtrl)SDFP_SM4_Ctrl},
    {CRYPT_EAL_IMPLCIPHER_FREECTX, (CRYPT_EAL_ImplCipherFreeCtx)SDFP_SM4_FreeCtx},
    CRYPT_EAL_FUNC_END
};
