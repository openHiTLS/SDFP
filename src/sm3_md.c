#include <string.h>
#include <stdbool.h>

#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "sdf_dl.h"
#include "bsl_err.h"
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

static void *CRYPT_SM3_NewCtx(void *prov, int32_t algId)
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
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    ctx->hSessionHandle = hSessionHandle;
    ctx->hDeviceHandle = provCtx->hDeviceHandle;
    return ctx;
}

static int32_t CRYPT_SM3_InitCtx(void *c, BSL_Param *param)
{
    (void)param;
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL) {
        return CRYPT_NULL_INPUT;
    }

    /* Plain SM3, no ZA parameters */
    int ret = SDF_DL_HashInit(ctx->hSessionHandle, SGD_SM3, NULL, NULL, 0);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM3_Update(void *c, const uint8_t *input, uint32_t len)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || (input == NULL && len != 0)) {
        return CRYPT_NULL_INPUT;
    }
    int ret = SDF_DL_HashUpdate(ctx->hSessionHandle, (unsigned char *)input, len);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM3_Final(void *c, uint8_t *out, uint32_t *outLen)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    if (ctx == NULL || ctx->hSessionHandle == NULL || out == NULL || outLen == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (*outLen < SM3_MD_SIZE) {
        return CRYPT_INVALID_ARG;
    }
    unsigned int tmpLen = *outLen;
    int ret = SDF_DL_HashFinal(ctx->hSessionHandle, out, &tmpLen);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        return SDFP_ERR_HASH;
    }
    *outLen = tmpLen;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_SM3_DeInit(void *c)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    SDFP_SM3_CleanCtx(ctx);
    return CRYPT_SUCCESS;
}

static void *CRYPT_SM3_DupCtx(const void *c)
{
    const SDFP_SM3_Ctx *src = (const SDFP_SM3_Ctx *)c;
    if (src == NULL || src->hSessionHandle == NULL) {
        return NULL;
    }
    /* Duplicate by opening a fresh session; hash state is not cloned */
    SDFP_SM3_Ctx *dst = (SDFP_SM3_Ctx *)BSL_SAL_Calloc(1u, sizeof(SDFP_SM3_Ctx));
    if (dst == NULL) {
        return NULL;
    }
    int ret = SDF_DL_OpenSession(src->hDeviceHandle, &dst->hSessionHandle);
    if (ret != SDR_OK) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_Free(dst);
        return NULL;
    }
    dst->hDeviceHandle = src->hDeviceHandle;
    return dst;
}

static void CRYPT_SM3_FreeCtx(void *c)
{
    SDFP_SM3_Ctx *ctx = (SDFP_SM3_Ctx *)c;
    SDFP_SM3_CleanCtx(ctx);
    BSL_SAL_Free(ctx);
}

const CRYPT_EAL_Func g_EalMdSm3[] = {
    {CRYPT_EAL_IMPLMD_NEWCTX, (CRYPT_EAL_ImplMdNewCtx)CRYPT_SM3_NewCtx},
    {CRYPT_EAL_IMPLMD_INITCTX, (CRYPT_EAL_ImplMdInitCtx)CRYPT_SM3_InitCtx},
    {CRYPT_EAL_IMPLMD_UPDATE, (CRYPT_EAL_ImplMdUpdate)CRYPT_SM3_Update},
    {CRYPT_EAL_IMPLMD_FINAL, (CRYPT_EAL_ImplMdFinal)CRYPT_SM3_Final},
    {CRYPT_EAL_IMPLMD_DEINITCTX, (CRYPT_EAL_ImplMdDeInitCtx)CRYPT_SM3_DeInit},
    {CRYPT_EAL_IMPLMD_FREECTX, (CRYPT_EAL_ImplMdFreeCtx)CRYPT_SM3_FreeCtx},
    CRYPT_EAL_FUNC_END
};
