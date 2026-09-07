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
#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"
#include "crypt_params_key.h"

#include "provider.h"
#include "sdf_dl.h"
#include "sdfp_errno.h"
#include "sm2_local.h"

typedef struct {
    void *hSessionHandle;
    void *hDeviceHandle;
} SDFP_SM3_Ctx;

static void SDFP_SM3_CleanCtx(SDFP_SM3_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->hSessionHandle != NULL) {
        (void)SDF_DL_CloseSession(ctx->hSessionHandle);
        ctx->hSessionHandle = NULL;
    }
}

static void *SDFP_SM3_NewCtx(void *prov, int32_t algId)
{
    if (algId != CRYPT_MD_SM3 || prov == NULL) {
        return NULL;
    }

    CRYPT_EAL_ProvCtx *provCtx = (CRYPT_EAL_ProvCtx *)prov;
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)BSL_SAL_Calloc(1u, sizeof(SDFP_SM3_Ctx));
    if (ctx == NULL) {
        return NULL;
    }

    void *hSessionHandle = NULL;
    int ret = SDF_DL_OpenSession(provCtx->hDeviceHandle, &hSessionHandle);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    ctx->hSessionHandle = hSessionHandle;
    ctx->hDeviceHandle  = provCtx->hDeviceHandle;
    return ctx;
}

static int32_t SDFP_SM3_InitCtx(void *c, BSL_Param *param)
{
    (void)param;
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    /* Plain SM3, no ZA parameters */
    int ret = SDF_DL_HashInit(ctx->hSessionHandle, SGD_SM3, NULL, NULL, 0);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_HASH;
    }
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM3_Update(void *c, const uint8_t *input, uint32_t len)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || (input == NULL && len != 0)) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    int ret = SDF_DL_HashUpdate(ctx->hSessionHandle, (unsigned char *)input, len);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_HASH;
    }
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM3_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (*outLen < SM3_MD_SIZE) {
        SDFP_LOG(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    unsigned int tmpLen = *outLen;
    int ret = SDF_DL_HashFinal(ctx->hSessionHandle, out, &tmpLen);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_HASH;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t SDFP_SM3_DeInit(void *c)
{
    /*
     * Method A: session is held for the ctx lifetime.
     * DeInit is a no-op here; the next InitCtx (HashInit) will reset
     * the SDF hash state. Session is closed only in FreeCtx.
     */
    (void)c;
    return CRYPT_SUCCESS;
}

static void SDFP_SM3_FreeCtx(void *c)
{
    SDFP_SM3_CleanCtx((SDFP_SM3_Ctx *)c);
    BSL_SAL_Free(c);
}

static int32_t SDFP_SM3_GetParam(void *libCtx, BSL_Param *param)
{
    (void)libCtx;
    if (param == NULL) {
        SDFP_LOG(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    /* SM3 produces 32-byte (256-bit) digest */
    uint16_t digestSize = SM3_MD_SIZE;
    uint16_t blockSize  = 64; /* SM3 block size is 64 bytes */

    /* Set digest size parameter */
    BSL_Param *digestSizeParam = BSL_PARAM_FindParam(param, CRYPT_PARAM_MD_DIGEST_SIZE);
    if (digestSizeParam != NULL) {
        if (digestSizeParam->value == NULL || digestSizeParam->valueLen < sizeof(uint16_t)) {
            SDFP_LOG(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        memcpy(digestSizeParam->value, &digestSize, sizeof(uint16_t));
    }

    /* Set block size parameter */
    BSL_Param *blockSizeParam = BSL_PARAM_FindParam(param, CRYPT_PARAM_MD_BLOCK_SIZE);
    if (blockSizeParam != NULL) {
        if (blockSizeParam->value == NULL || blockSizeParam->valueLen < sizeof(uint16_t)) {
            SDFP_LOG(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        memcpy(blockSizeParam->value, &blockSize, sizeof(uint16_t));
    }

    return CRYPT_SUCCESS;
}

const CRYPT_EAL_Func g_EalMdSm3[] = {
    {CRYPT_EAL_IMPLMD_NEWCTX,    (CRYPT_EAL_ImplMdNewCtx)SDFP_SM3_NewCtx},
    {CRYPT_EAL_IMPLMD_INITCTX,   (CRYPT_EAL_ImplMdInitCtx)SDFP_SM3_InitCtx},
    {CRYPT_EAL_IMPLMD_UPDATE,    (CRYPT_EAL_ImplMdUpdate)SDFP_SM3_Update},
    {CRYPT_EAL_IMPLMD_FINAL,     (CRYPT_EAL_ImplMdFinal)SDFP_SM3_Final},
    {CRYPT_EAL_IMPLMD_DEINITCTX, (CRYPT_EAL_ImplMdDeInitCtx)SDFP_SM3_DeInit},
    {CRYPT_EAL_IMPLMD_FREECTX,   (CRYPT_EAL_ImplMdFreeCtx)SDFP_SM3_FreeCtx},
    {CRYPT_EAL_IMPLMD_GETPARAM,  (CRYPT_EAL_ImplMdGetParam)SDFP_SM3_GetParam},
    CRYPT_EAL_FUNC_END
};
