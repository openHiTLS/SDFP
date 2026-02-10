#include <string.h>

#include "bsl_list.h"
#include "crypt_errno.h"
#include "crypt_params_key.h"
#include "crypt_eal_md.h"
#include "crypt_eal_implprovider.h"

#include "provider.h"
#include "rsa_local.h"
#include "crypt_utils.h"
#include "crypt_encode_internal.h"
#include "log.h"

static void *CRYPT_RSA_NewCtxEx(CRYPT_EAL_ProvCtx *provCtx, int32_t algId)
{
    CRYPT_RSA_Ctx *ctx = NULL;
    void *hDeviceHandle = NULL;
    void *hSessionHandle = NULL;
    int32_t ret;

    if (algId != CRYPT_PKEY_RSA)
        return NULL;

    ctx = BSL_SAL_Calloc(1u, sizeof(CRYPT_RSA_Ctx));
    if (ctx == NULL) {
        return NULL;
    }

    ret = SDF_OpenDevice(&hDeviceHandle);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_OpenDevice error, ret = %08x", ret);
        BSL_SAL_Free(ctx);
        return NULL;
    }

    ret = SDF_OpenSession(hDeviceHandle, &hSessionHandle);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_OpenSession error, ret = %08x", ret);
        SDF_CloseDevice(hDeviceHandle);
        BSL_SAL_Free(ctx);
        return NULL;
    }
    ctx->hSessionHandle = hSessionHandle;
    ctx->hDeviceHandle = hDeviceHandle;

    /* Copy password from provider context if available */
    if (provCtx != NULL && provCtx->pass != NULL && provCtx->passLen > 0) {
        ctx->pass = BSL_SAL_Malloc(provCtx->passLen);
        if (ctx->pass == NULL) {
            SDF_CloseSession(hSessionHandle);
            SDF_CloseDevice(hDeviceHandle);
            BSL_SAL_Free(ctx);
            return NULL;
        }
        memcpy(ctx->pass, provCtx->pass, provCtx->passLen);
        ctx->passLen = provCtx->passLen;
    }

    return ctx;
}

static int32_t GetRsaParam(const BSL_Param *params, int32_t type, const uint8_t **value, uint32_t *valueLen)
{
    const BSL_Param *temp = BSL_PARAM_FindConstParam(params, type);
    if (temp == NULL || temp->valueLen == 0 || temp->value == NULL) {
        return CRYPT_INVALID_ARG;
    }

    *value = temp->value;
    *valueLen = temp->valueLen;
    return CRYPT_SUCCESS;
}

static int32_t GetRsaBits(const BSL_Param *params, uint32_t *bits)
{   
    uint32_t bitsLen = sizeof(*bits);
    const BSL_Param *temp = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_BITS);
    if (temp == NULL) {
        return CRYPT_INVALID_ARG;
    }
    
    int32_t ret = BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_BITS, BSL_PARAM_TYPE_UINT32, bits, &bitsLen);
    if (ret != BSL_SUCCESS) {
        return CRYPT_INVALID_ARG;
    }
    
    return CRYPT_SUCCESS;
}

static int32_t ValidateRsaParams(uint32_t eLen, uint32_t bits)
{
    /* the length of e cannot be greater than bits */
    if (eLen > BN_BITS_TO_BYTES(bits)) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_NewParaEx(CRYPT_RSA_Ctx *ctx, const BSL_Param *para)
{
    const uint8_t *e = NULL;
    uint32_t eLen = 0;
    int32_t ret = GetRsaParam(para, CRYPT_PARAM_RSA_E, &e, &eLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint32_t bits = 0;
    ret = GetRsaBits(para, &bits);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = ValidateRsaParams(eLen, bits);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ctx->bits = bits;
    BSL_SAL_Free(ctx->e);

    ctx->e = BSL_SAL_Calloc(1, eLen);
    if (ctx->e == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    memcpy(ctx->e, e, eLen);
    ctx->eLen = eLen;

    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_SetParaEx(CRYPT_RSA_Ctx *ctx, const BSL_Param *para)
{
    if (ctx == NULL || para == NULL) {
        return CRYPT_NULL_INPUT;
    }

    int32_t ret;
    if (BSL_PARAM_FindConstParam(para, CRYPT_PARAM_RSA_E) == NULL) {
        return CRYPT_SUCCESS;
    }
    ret = CRYPT_RSA_NewParaEx(ctx, para);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_Gen(CRYPT_RSA_Ctx *ctx)
{
    RSArefPublicKey *PublicKey = NULL;
    RSArefPrivateKey *PrivateKey = NULL;
    int32_t ret;

    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }

    PrivateKey = BSL_SAL_Calloc(1u, sizeof(RSArefPrivateKey));
    PublicKey = BSL_SAL_Calloc(1u, sizeof(RSArefPublicKey));
    if (PrivateKey == NULL || PublicKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    ret = SDF_GenerateKeyPair_RSA(ctx->hSessionHandle, ctx->bits, PublicKey, PrivateKey);
    if (ret != SDR_OK) {
        LOG_ERROR("SDF_GenerateKeyPair_RSA error, ret = %08x", ret);
        BSL_SAL_Free(PublicKey);
        BSL_SAL_Free(PrivateKey);
        return CRYPT_RSA_NOR_KEYGEN_FAIL;
    }
    BSL_SAL_Free(ctx->PublicKey);
    BSL_SAL_Free(ctx->PrivateKey);
    ctx->PublicKey = PublicKey;
    ctx->PrivateKey = PrivateKey;

    return CRYPT_SUCCESS;
}

// If n and d are not NULL, p and q are optional. If p and q exist, qInv, dP, and dQ need to be calculated.
static int32_t SetPrvBasicCheck(const CRYPT_RSA_Ctx *ctx, const CRYPT_RsaPrv *prv)
{
    if (ctx == NULL || prv == NULL || prv->n == NULL || prv->d == NULL || prv->nLen == 0) {
        return CRYPT_NULL_INPUT;
    }
    if (prv->nLen > RSA_MAX_MODULUS_LEN) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t SetPrvBnLenCheck(const CRYPT_RsaPrv *prv)
{
    /* The length of n is used as the length of a BigNum. The lengths of d, p, and q are not greater than n. */
    uint32_t bytes = prv->nLen;
    uint32_t hbytes = (bytes + 1) / 2;
    if (prv->dLen > bytes || prv->eLen > bytes) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    if (prv->pLen > hbytes || prv->qLen > hbytes ||
        prv->dPLen > hbytes || prv->dQLen > hbytes ||
        prv->qInvLen > hbytes) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_SetPrvKey(CRYPT_RSA_Ctx *ctx, const CRYPT_RsaPrv *prv)
{
    RSArefPrivateKey *PrivateKey = NULL;
    uint8_t zero[RSA_MAX_MODULUS_LEN] = {0};

    int32_t ret = SetPrvBasicCheck(ctx, prv);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = SetPrvBnLenCheck(prv);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (memcmp(prv->n, zero, prv->nLen - 1) == 0) {
        // data with leading 0x00, use it as KeyIndex
        ctx->KeyIndex = prv->n[prv->nLen - 1];
    } else {
        PrivateKey = BSL_SAL_Calloc(1u, sizeof(RSArefPrivateKey));
        if (PrivateKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }

        PrivateKey->bits = prv->nLen * 8;
        memcpy(PrivateKey->m + sizeof(PrivateKey->m) - prv->nLen, prv->n, prv->nLen);
        memcpy(PrivateKey->d + sizeof(PrivateKey->d) - prv->dLen, prv->d, prv->dLen);
        if (prv->e != NULL) {
            memcpy(PrivateKey->e + sizeof(PrivateKey->e) - prv->eLen, prv->e, prv->eLen);
        }
        if (prv->p != NULL) {
            memcpy(PrivateKey->prime[0] + sizeof(PrivateKey->prime[0]) - prv->pLen, prv->p, prv->pLen);
        }
        if (prv->q != NULL) {
            memcpy(PrivateKey->prime[1] + sizeof(PrivateKey->prime[1]) - prv->qLen, prv->q, prv->qLen);
        }
        if (prv->dP != NULL) {
            memcpy(PrivateKey->pexp[0] + sizeof(PrivateKey->pexp[0]) - prv->dPLen, prv->dP, prv->dPLen);
        }
        if (prv->dQ != NULL) {
            memcpy(PrivateKey->pexp[1] + sizeof(PrivateKey->pexp[1]) - prv->dQLen, prv->dQ, prv->dQLen);
        }
        if (prv->qInv != NULL) {
            memcpy(PrivateKey->coef + sizeof(PrivateKey->coef) - prv->qInvLen, prv->qInv, prv->qInvLen);
        }
        BSL_SAL_Free(ctx->PrivateKey);
        ctx->PrivateKey = PrivateKey;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_SetPrvKeyEx(CRYPT_RSA_Ctx *ctx, const BSL_Param *para)
{
    if (para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_RsaPrv prv = {0};
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_N, &prv.n, &prv.nLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_D, &prv.d, &prv.dLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_E, &prv.e, &prv.eLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_P, &prv.p, &prv.pLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_Q, &prv.q, &prv.qLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_DP, &prv.dP, &prv.dPLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_DQ, &prv.dQ, &prv.dQLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_QINV, &prv.qInv, &prv.qInvLen);
    return CRYPT_RSA_SetPrvKey(ctx, &prv);
}

static int32_t SetPubBasicCheck(const CRYPT_RSA_Ctx *ctx, const CRYPT_RsaPub *pub)
{
    if (ctx == NULL || pub == NULL || pub->n == NULL || pub->e == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (pub->nLen > RSA_MAX_MODULUS_LEN) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    /* The length of n is used as the length of a BigNum, and the length of e is not greater than n. */
    if (pub->eLen > pub->nLen) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    return CRYPT_SUCCESS;
}   

static int32_t CRYPT_RSA_SetPubKey(CRYPT_RSA_Ctx *ctx, const CRYPT_RsaPub *pub)
{
    RSArefPublicKey *PublicKey = NULL;

    int32_t ret = SetPubBasicCheck(ctx, pub);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));

    PublicKey = BSL_SAL_Calloc(1u, sizeof(RSArefPublicKey));
    if (PublicKey == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    PublicKey->bits = pub->nLen * 8;
    memcpy(PublicKey->m + sizeof(PublicKey->m) - pub->nLen, pub->n, pub->nLen);
    memcpy(PublicKey->e + sizeof(PublicKey->e) - pub->eLen, pub->e, pub->eLen);

    BSL_SAL_Free(ctx->PublicKey);
    ctx->PublicKey = PublicKey;
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_SetPubKeyEx(CRYPT_RSA_Ctx *ctx, const BSL_Param *para)
{
    if (para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_RsaPub pub = {0};
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_N, &pub.n, &pub.nLen);
    (void)GetConstParamValue(para, CRYPT_PARAM_RSA_E, &pub.e, &pub.eLen);
    return CRYPT_RSA_SetPubKey(ctx, &pub);
}

static int32_t GetPrvBasicCheck(const CRYPT_RSA_Ctx *ctx, const CRYPT_RsaPrv *prv)
{
    // ctx\ctx->prvKey\prv is not empty.
    if (ctx == NULL || prv == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->PrivateKey == NULL && ctx->KeyIndex == 0) {
        return CRYPT_RSA_ERR_NO_PRVKEY_INFO;
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_GetPrvKey(const CRYPT_RSA_Ctx *ctx, CRYPT_RsaPrv *prv)
{
    int32_t ret = GetPrvBasicCheck(ctx, prv);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (ctx->KeyIndex != 0) {
        uint32_t bytes = BN_BITS_TO_BYTES(CRYPT_RSA_GetBits_ex(ctx));
        if (prv->n == NULL) {
            return CRYPT_NULL_INPUT;
        }
        if (prv->nLen < bytes) {
            return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
        }

        // data with leading 0x00, use it as KeyIndex
        memset(prv->n, 0x00, bytes - 1);
        prv->n[bytes - 1] = ctx->KeyIndex;
        prv->nLen = bytes;
    } else {
        uint32_t bytes = BN_BITS_TO_BYTES(ctx->PrivateKey->bits);
        uint32_t hbytes = (bytes + 1) / 2;
        if (prv->n == NULL || prv->d == NULL) {
            return CRYPT_NULL_INPUT;
        }
        if (prv->nLen < bytes || prv->dLen < bytes) {
            return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
        }

        memcpy(prv->n, ctx->PrivateKey->m + sizeof(ctx->PrivateKey->m) - bytes, bytes);
        prv->nLen = bytes;
        memcpy(prv->d, ctx->PrivateKey->d + sizeof(ctx->PrivateKey->d) - bytes, bytes);
        prv->dLen = bytes;

        if (prv->e != NULL) {
            if (prv->eLen < bytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->e, ctx->PrivateKey->e + sizeof(ctx->PrivateKey->e) - bytes, bytes);
            prv->eLen = bytes;
        }
        if (prv->p != NULL) {
            if (prv->pLen < hbytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->p, ctx->PrivateKey->prime[0] + sizeof(ctx->PrivateKey->prime[0]) - hbytes, hbytes);
            prv->pLen = hbytes;
        }
        if (prv->q != NULL) {
            if (prv->qLen < hbytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->q, ctx->PrivateKey->prime[1] + sizeof(ctx->PrivateKey->prime[1]) - hbytes, hbytes);
            prv->qLen = hbytes;
        }
        if (prv->dP != NULL) {
            if (prv->dPLen < hbytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->dP, ctx->PrivateKey->pexp[0] + sizeof(ctx->PrivateKey->pexp[0]) - hbytes, hbytes);
            prv->dPLen = hbytes;
        }
        if (prv->dQ != NULL) {
            if (prv->dQLen < hbytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->dQ, ctx->PrivateKey->pexp[1] + sizeof(ctx->PrivateKey->pexp[1]) - hbytes, hbytes);
            prv->dQLen = hbytes;
        }
        if (prv->qInv != NULL) {
            if (prv->qInvLen < hbytes) {
                return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
            }
            memcpy(prv->qInv, ctx->PrivateKey->coef + sizeof(ctx->PrivateKey->coef) - hbytes, hbytes);
            prv->qInvLen = hbytes;
        }
    }
    return CRYPT_SUCCESS;
}

static int32_t CRYPT_RSA_GetPrvKeyEx(const CRYPT_RSA_Ctx *ctx, BSL_Param *para)
{
    if (para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_RsaPrv prv =  {0};
    BSL_Param *paramN = GetParamValue(para, CRYPT_PARAM_RSA_N, &prv.n, &prv.nLen);
    BSL_Param *paramD = GetParamValue(para, CRYPT_PARAM_RSA_D, &prv.d, &prv.dLen);
    BSL_Param *paramE = GetParamValue(para, CRYPT_PARAM_RSA_E, &prv.e, &prv.eLen);
    BSL_Param *paramP = GetParamValue(para, CRYPT_PARAM_RSA_P, &prv.p, &prv.pLen);
    BSL_Param *paramQ = GetParamValue(para, CRYPT_PARAM_RSA_Q, &prv.q, &prv.qLen);
    BSL_Param *paramDP = GetParamValue(para, CRYPT_PARAM_RSA_DP, &prv.dP, &prv.dPLen);
    BSL_Param *paramDQ = GetParamValue(para, CRYPT_PARAM_RSA_DQ, &prv.dQ, &prv.dQLen);
    BSL_Param *paramQInv = GetParamValue(para, CRYPT_PARAM_RSA_QINV, &prv.qInv, &prv.qInvLen);
    int32_t ret = CRYPT_RSA_GetPrvKey(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    paramN->useLen = prv.nLen;
    paramD->useLen = prv.dLen;
    if (paramE != NULL) {
        paramE->useLen = prv.eLen;
    }
    if (paramP != NULL) {
        paramP->useLen = prv.pLen;
    }
    if (paramQ != NULL) {
        paramQ->useLen = prv.qLen;
    }
    if (paramDP != NULL) {
        paramDP->useLen = prv.dPLen;
    }
    if (paramDQ != NULL) {
        paramDQ->useLen = prv.dQLen;
    }
    if (paramQInv != NULL) {
        paramQInv->useLen = prv.qInvLen;
    }
    return ret;
}

static int32_t CRYPT_RSA_GetPubKey(const CRYPT_RSA_Ctx *ctx, CRYPT_RsaPub *pub)
{
    RSArefPublicKey *PublicKey = NULL;
    int32_t ret;

    if (ctx == NULL || pub == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (pub->n == NULL || pub->e == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->PublicKey == NULL && ctx->KeyIndex == 0) {
        return CRYPT_RSA_ERR_NO_PUBKEY_INFO;
    }

    if (ctx->PublicKey != NULL) {
        PublicKey = ctx->PublicKey;
    } else {
        PublicKey = BSL_SAL_Calloc(1u, sizeof(RSArefPublicKey));
        if (PublicKey == NULL) {
            return CRYPT_MEM_ALLOC_FAIL;
        }

        ret = SDF_ExportSignPublicKey_RSA(ctx->hSessionHandle, ctx->KeyIndex, PublicKey);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ExportSignPublicKey_RSA error, ret = %08x", ret);
            ret = BSL_INTERNAL_EXCEPTION;
            goto ERR;
        }
    }
    uint32_t bytes = BN_BITS_TO_BYTES(PublicKey->bits);
    if (pub->nLen < bytes || pub->eLen < bytes) {
        ret = CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
        goto ERR;
    }
    memcpy(pub->n, PublicKey->m + sizeof(PublicKey->m) - bytes, bytes);
    pub->nLen = bytes; 
    memcpy(pub->e, PublicKey->e + sizeof(PublicKey->e) - bytes, bytes);
    pub->eLen = bytes;

    ret = CRYPT_SUCCESS;
ERR:
    if (PublicKey != ctx->PublicKey) {
        BSL_SAL_Free(PublicKey);
    }
    return ret;
}

static int32_t CRYPT_RSA_GetPubKeyEx(const CRYPT_RSA_Ctx *ctx, BSL_Param *para)
{
    if (para == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_RsaPub pub =  {0};
    BSL_Param *paramN = GetParamValue(para, CRYPT_PARAM_RSA_N, &pub.n, &pub.nLen);
    BSL_Param *paramE = GetParamValue(para, CRYPT_PARAM_RSA_E, &pub.e, &pub.eLen);
    int32_t ret = CRYPT_RSA_GetPubKey(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    paramN->useLen = pub.nLen;
    paramE->useLen = pub.eLen;
    return ret;
}

static void CRYPT_RSA_FreeCtx(CRYPT_RSA_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }

    BSL_SAL_Free(ctx->PrivateKey);
    BSL_SAL_Free(ctx->PublicKey);
    BSL_SAL_Free(ctx->e);
    BSL_SAL_Free(ctx->label.data);
    if (ctx->pass != NULL) {
        (void)memset(ctx->pass, 0, ctx->passLen);
        BSL_SAL_Free(ctx->pass);
    }
    SDF_CloseSession(ctx->hSessionHandle);
    SDF_CloseDevice(ctx->hDeviceHandle);
    BSL_SAL_Free(ctx);
}

static CRYPT_RSA_Ctx *CRYPT_RSA_DupCtx(CRYPT_RSA_Ctx *ctx)
{
    int32_t ret;

    if (ctx == NULL) {
        return NULL;
    }
    CRYPT_RSA_Ctx *newCtx = NULL;
    newCtx = BSL_SAL_Calloc(1u, sizeof(CRYPT_RSA_Ctx));
    if (newCtx == NULL) {
        return NULL;
    }

    if (ctx->PublicKey != NULL) {
        newCtx->PublicKey = BSL_SAL_Calloc(1u, sizeof(RSArefPublicKey));
        if (newCtx->PublicKey == NULL)
            goto ERR;

        *(newCtx->PublicKey) = *(ctx->PublicKey);
    }
    if (ctx->PrivateKey != NULL) {
        newCtx->PrivateKey = BSL_SAL_Calloc(1u, sizeof(RSArefPrivateKey));
        if (newCtx->PrivateKey == NULL)
            goto ERR;

        *(newCtx->PrivateKey) = *(ctx->PrivateKey);
    }
    if (ctx->hDeviceHandle != NULL) {
        ret = SDF_OpenDevice(&newCtx->hDeviceHandle);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_OpenDevice error, ret = %08x", ret);
            goto ERR;
        }
    }
    if (ctx->hSessionHandle != NULL) {
        ret = SDF_OpenSession(newCtx->hDeviceHandle, &newCtx->hSessionHandle);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_OpenSession error, ret = %08x", ret);
            goto ERR;
        }
    }
    GOTO_ERR_IF_SRC_NOT_NULL(newCtx->e, ctx->e, BSL_SAL_Dump(ctx->e, ctx->eLen), CRYPT_MEM_ALLOC_FAIL);
    newCtx->eLen = ctx->eLen;
    
    GOTO_ERR_IF_SRC_NOT_NULL(newCtx->label.data, ctx->label.data, BSL_SAL_Dump(ctx->label.data,
        ctx->label.len), CRYPT_MEM_ALLOC_FAIL);
    newCtx->label.len = ctx->label.len;

    newCtx->bits = ctx->bits;
    newCtx->KeyIndex = ctx->KeyIndex;
    newCtx->pad = ctx->pad;

    if (ctx->pass != NULL && ctx->passLen > 0) {
        newCtx->pass = BSL_SAL_Malloc(ctx->passLen);
        if (newCtx->pass == NULL) {
            goto ERR;
        }
        memcpy(newCtx->pass, ctx->pass, ctx->passLen);
        newCtx->passLen = ctx->passLen;
    }

    return newCtx;

ERR:
    CRYPT_RSA_FreeCtx(newCtx);
    return NULL;
}

static int32_t CRYPT_RSA_Check(uint32_t checkType, const CRYPT_RSA_Ctx *pkey1, const CRYPT_RSA_Ctx *pkey2)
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

static int32_t CRYPT_RSA_Cmp(const CRYPT_RSA_Ctx *a, const CRYPT_RSA_Ctx *b)
{
    RETURN_RET_IF(a == NULL || b == NULL, CRYPT_NULL_INPUT);

    RETURN_RET_IF(a->PublicKey == NULL || b->PublicKey == NULL, CRYPT_RSA_NO_KEY_INFO);

    uint32_t bytes = BN_BITS_TO_BYTES(a->PublicKey->bits);
    uint32_t bytes1 = BN_BITS_TO_BYTES(b->PublicKey->bits);
    if (bytes != bytes1) {
        return CRYPT_RSA_PUBKEY_NOT_EQUAL;
    }
    RETURN_RET_IF(memcmp(a->PublicKey->m + sizeof(a->PublicKey->m) - bytes,
                         b->PublicKey->m + sizeof(b->PublicKey->m) - bytes, bytes) != 0 ||
                  memcmp(a->PublicKey->e + sizeof(a->PublicKey->e) - bytes,
                         b->PublicKey->e + sizeof(b->PublicKey->e) - bytes, bytes) != 0,
                  CRYPT_RSA_PUBKEY_NOT_EQUAL);

    return CRYPT_SUCCESS;
}

static int32_t SetEmsaPkcsV15(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_RSA_SET_EMS_PKCSV15_LEN_ERROR;
    }
    static const uint32_t SIGN_MD_ID_LIST[] = { CRYPT_MD_SHA224, CRYPT_MD_SHA256,
        CRYPT_MD_SHA384, CRYPT_MD_SHA512, CRYPT_MD_SM3, CRYPT_MD_SHA1, CRYPT_MD_MD5
    };

    int32_t mdId = *(int32_t *)val;
    if (ParamIdIsValid(mdId, SIGN_MD_ID_LIST, sizeof(SIGN_MD_ID_LIST) / sizeof(SIGN_MD_ID_LIST[0])) == false) {
        // This hash algorithm is not supported.
        return CRYPT_RSA_ERR_MD_ALGID;
    }
    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));
    ctx->pad.type = EMSA_PKCSV15;
    ctx->pad.para.pkcsv15.mdId = mdId;
    return CRYPT_SUCCESS;
}

static int32_t MdIdCheckSha1Sha2(CRYPT_MD_AlgId id)
{
    if (id < CRYPT_MD_MD5 || id > CRYPT_MD_SHA512) {
        return CRYPT_EAL_ERR_ALGID;
    }
    return CRYPT_SUCCESS;
}

uint32_t CRYPT_RSA_GetBits_ex(const CRYPT_RSA_Ctx *ctx)
{
    RSArefPublicKey *PublicKey = NULL;
    int32_t bits = 0;
    int32_t ret;
    
    if (ctx == NULL) {
        return 0;
    }
    if (ctx->bits != 0) {
        return ctx->bits;
    }
    if (ctx->PrivateKey != NULL) {
        return ctx->PrivateKey->bits;
    }
    if (ctx->PublicKey != NULL) {
        return ctx->PublicKey->bits;
    }
    if (ctx->KeyIndex != 0) {
        PublicKey = BSL_SAL_Calloc(1u, sizeof(RSArefPublicKey));
        if (PublicKey == NULL) {
            return 0;
        }

        ret = SDF_ExportEncPublicKey_RSA(ctx->hSessionHandle, ctx->KeyIndex, PublicKey);
        if (ret != SDR_OK) {
            LOG_ERROR("SDF_ExportEncPublicKey_RSA error, ret = %08x", ret);
            BSL_SAL_Free(PublicKey);
            return 0;
        }
        bits = PublicKey->bits;
        BSL_SAL_Free(PublicKey);
        return bits;
    }
    return 0;
}

// ref. NIST.SP.800-57 Section 5.6.1.1
static int32_t BN_SecBits(int32_t pubLen, int32_t prvLen)
{
    int32_t bits = 256; // the secure length is initialized to a maximum of 256
    int32_t level[] = {1024, 2048, 3072, 7680, 15360, INT32_MAX};
    int32_t secbits[] = {0, 80, 112, 128, 192, 256};
    for (int32_t loc = 0; loc < (int32_t)(sizeof(level) / sizeof(level[0])); loc++) {
        if (pubLen < level[loc]) {
            bits = secbits[loc];
            break;
        }
    }

    if (prvLen == -1) { // In IFC algorithm, the security length only needs to consider the modulus number.
        return bits;
    }
    bits = ((prvLen / 2) >= bits) ? bits : (prvLen / 2); // The security length of FFC algorithm is considering prvLen/2
    // Encryption does not use the algorithm/key combination which security strength is less than 112 bits
    // such as less than 80 bits
    return (bits < 80) ? 0 : bits;
}  

int32_t CRYPT_RSA_GetSecBits_ex(const CRYPT_RSA_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    int32_t bits = (int32_t)CRYPT_RSA_GetBits_ex(ctx);
    return BN_SecBits(bits, -1);
}

uint32_t CRYPT_RSA_GetSignLen_ex(const CRYPT_RSA_Ctx *ctx)
{
    return BN_BITS_TO_BYTES(CRYPT_RSA_GetBits_ex(ctx));
}

static uint32_t RSAGetKeyLen(CRYPT_RSA_Ctx *ctx)
{
    return BN_BITS_TO_BYTES(CRYPT_RSA_GetBits_ex(ctx));
}

static int32_t SetEmsaPss(CRYPT_RSA_Ctx *ctx, RSA_PadingPara *pad)
{
    uint32_t bits = CRYPT_RSA_GetBits_ex(ctx);
    if (bits == 0) {
        // The valid key information does not exist.
        return CRYPT_RSA_NO_KEY_INFO;
    }
    if (pad->saltLen < CRYPT_RSA_SALTLEN_TYPE_AUTOLEN) {
        return  CRYPT_RSA_ERR_SALT_LEN;
    }
    uint32_t saltLen = (uint32_t)pad->saltLen;
    if (pad->saltLen == CRYPT_RSA_SALTLEN_TYPE_HASHLEN) {
        saltLen = CRYPT_EAL_MdGetDigestSize(pad->mdId);
    }
    uint32_t bytes = BN_BITS_TO_BYTES(bits);
    // The minimum specification supported by RSA is 1K,
    // and the maximum hash length supported by the hash algorithm is 64 bytes.
    // Therefore, specifying the salt length as the maximum available length is satisfied.
    if (pad->saltLen != CRYPT_RSA_SALTLEN_TYPE_MAXLEN && pad->saltLen != CRYPT_RSA_SALTLEN_TYPE_AUTOLEN &&
        saltLen > bytes - CRYPT_EAL_MdGetDigestSize(pad->mdId) - 2) {
        // maximum length of the salt is padLen-mdMethod->GetDigestSize-2
        // The configured salt length does not meet the specification.
        return CRYPT_RSA_ERR_PSS_SALT_LEN;
    }
    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));
    (void)memcpy(&(ctx->pad.para.pss), pad, sizeof(RSA_PadingPara));
    ctx->pad.type = EMSA_PSS;
    ctx->pad.para.pss.mdId = pad->mdId;
    ctx->pad.para.pss.mgfId = pad->mgfId;
    return CRYPT_SUCCESS;
}

static int32_t RsaSetPss(CRYPT_RSA_Ctx *ctx, BSL_Param *param)
{
    int32_t ret;
    uint32_t len = 0;
    RSA_PadingPara padPara = {0};
    const BSL_Param *temp = NULL;
    if (param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if ((temp = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_MD_ID)) != NULL) {
        len = sizeof(padPara.mdId);
        GOTO_ERR_IF_EX(BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_MD_ID, BSL_PARAM_TYPE_INT32, &padPara.mdId, &len), ret);
    }
    if ((temp = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_MGF1_ID)) != NULL) {
        len = sizeof(padPara.mgfId);
        GOTO_ERR_IF_EX(BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_MGF1_ID, BSL_PARAM_TYPE_INT32, &padPara.mgfId, &len), ret);
    }
    if ((temp = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_SALTLEN)) != NULL) {
        len = sizeof(padPara.saltLen);
        GOTO_ERR_IF_EX(BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_SALTLEN,
            BSL_PARAM_TYPE_INT32, &padPara.saltLen, &len), ret);
    }
    ret = MdIdCheckSha1Sha2(padPara.mdId);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = MdIdCheckSha1Sha2(padPara.mgfId);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = SetEmsaPss(ctx, &padPara);
ERR:
    return ret;
}

static int32_t SetSalt(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    if (val == NULL || len == 0) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->PrivateKey == NULL) {
        return CRYPT_RSA_NO_KEY_INFO;
    }
    if (ctx->pad.type != EMSA_PSS) {
        // In non-PSS mode, salt information cannot be set.
        return CRYPT_RSA_SET_SALT_NOT_PSS_ERROR;
    }
    RSA_PadingPara *pad = &(ctx->pad.para.pss);
    if (pad->mdId == 0) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t bytes = BN_BITS_TO_BYTES(CRYPT_RSA_GetBits_ex(ctx));
    // The maximum salt length is padLen - mdMethod->GetDigestSize - 2
    if (len > bytes - CRYPT_EAL_MdGetDigestSize(pad->mdId) - 2) {
        // The configured salt length does not meet the specification.
        return CRYPT_RSA_ERR_SALT_LEN;
    }
    ctx->pad.salt.data = val;
    ctx->pad.salt.len = len;
    return CRYPT_SUCCESS;
}

static int32_t GetSaltLen(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    if (val == NULL || len == 0) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_RSA_GET_SALT_LEN_ERROR;
    }
    if (ctx->PrivateKey == NULL && ctx->PublicKey == NULL) {
        return CRYPT_RSA_NO_KEY_INFO;
    }
    if (ctx->pad.type != EMSA_PSS) {
        return CRYPT_RSA_GET_SALT_NOT_PSS_ERROR;
    }
    int32_t *ret = val;
    int32_t valTmp;
    RSA_PadingPara *pad = &(ctx->pad.para.pss);
    if (pad->mdId == 0) {
        return CRYPT_RSA_ERR_PSS_PARAMS;
    }
    uint32_t bytes = BN_BITS_TO_BYTES(CRYPT_RSA_GetBits_ex(ctx));
    if (pad->saltLen == CRYPT_RSA_SALTLEN_TYPE_HASHLEN) { // saltLen is -1
        valTmp = (int32_t)CRYPT_EAL_MdGetDigestSize(pad->mdId);
    } else if (pad->saltLen == CRYPT_RSA_SALTLEN_TYPE_MAXLEN ||
        pad->saltLen == CRYPT_RSA_SALTLEN_TYPE_AUTOLEN) {
        // RFC 8017: Max(salt length) = ceil(bits/8) - mdSize - 2
        valTmp = (int32_t)(bytes - CRYPT_EAL_MdGetDigestSize(pad->mdId) - 2);
    } else {
        valTmp = (int32_t)pad->saltLen;
    }
    if (valTmp < 0) {
        return CRYPT_RSA_ERR_SALT_LEN;
    }
    *ret = valTmp;
    return CRYPT_SUCCESS;
}

static int32_t GetPadding(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    RSA_PadType *valTmp = val;
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_INVALID_ARG;
    }
    *valTmp = ctx->pad.type;
    return CRYPT_SUCCESS;
}

static int32_t GetMd(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    CRYPT_MD_AlgId *valTmp = val;
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->pad.type == EMSA_PKCSV15) {
        *valTmp = ctx->pad.para.pkcsv15.mdId;
        return CRYPT_SUCCESS;
    }
    *valTmp = ctx->pad.para.pss.mdId;

    return CRYPT_SUCCESS;
}

static int32_t GetMgf(CRYPT_RSA_Ctx *ctx, void *val, uint32_t len)
{
    CRYPT_MD_AlgId *valTmp = val;
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_INVALID_ARG;
    }
    if (ctx->pad.type == EMSA_PKCSV15) {
        return CRYPT_RSA_ERR_ALGID;
    }
    *valTmp = ctx->pad.para.pss.mgfId;
    return CRYPT_SUCCESS;
}

static void SetOaep(CRYPT_RSA_Ctx *ctx, const RSA_PadingPara *val)
{
    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));
    (void)memcpy(&(ctx->pad.para.oaep), val, sizeof(RSA_PadingPara));
    ctx->pad.type = RSAES_OAEP;
    return;
}

static int32_t RsaSetOaep(CRYPT_RSA_Ctx *ctx, BSL_Param *param)
{
    int32_t ret;
    uint32_t len = 0;
    RSA_PadingPara padPara = {0};
    const BSL_Param *temp = NULL;
    if (param == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if ((temp = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_MD_ID)) != NULL) {
        len = sizeof(padPara.mdId);
        GOTO_ERR_IF_EX(BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_MD_ID,
            BSL_PARAM_TYPE_INT32, &padPara.mdId, &len), ret);
    }
    if ((temp = BSL_PARAM_FindConstParam(param, CRYPT_PARAM_RSA_MGF1_ID)) != NULL) {
        len = sizeof(padPara.mgfId);
        GOTO_ERR_IF_EX(BSL_PARAM_GetValue(temp, CRYPT_PARAM_RSA_MGF1_ID,
            BSL_PARAM_TYPE_INT32, &padPara.mgfId, &len), ret);
    }
    ret = MdIdCheckSha1Sha2(padPara.mdId);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = MdIdCheckSha1Sha2(padPara.mgfId);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    SetOaep(ctx, &padPara);
ERR:
    return ret;
}

static int32_t SetOaepLabel(CRYPT_RSA_Ctx *ctx, const void *val, uint32_t len)
{
    uint8_t *data = NULL;
    // val can be NULL
    if ((val == NULL && len != 0) || (len == 0 && val != NULL)) {
        return CRYPT_NULL_INPUT;
    }
    if (len == 0 && val == NULL) {
        BSL_SAL_FREE(ctx->label.data);
        ctx->label.data = NULL;
        ctx->label.len = 0;
        return CRYPT_SUCCESS;
    }
    data = (uint8_t *)BSL_SAL_Malloc(len);
    if (data == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    BSL_SAL_FREE(ctx->label.data);
    ctx->label.data = data;
    ctx->label.len = len;
    (void)memcpy(ctx->label.data, val, len);
    return CRYPT_SUCCESS;
}

static int32_t SetRsaesPkcsV15(CRYPT_RSA_Ctx *ctx, const void *val, uint32_t len)
{
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_RSA_SET_EMS_PKCSV15_LEN_ERROR;
    }

    (void)memset(&(ctx->pad), 0, sizeof(RSAPad));
    ctx->pad.para.pkcsv15.mdId = *(const int32_t *)val;
    ctx->pad.type = RSAES_PKCSV15;
    return CRYPT_SUCCESS;
}

static int32_t SetRsaesPkcsV15Tls(CRYPT_RSA_Ctx *ctx, const void *val, uint32_t len)
{
    int32_t ret = SetRsaesPkcsV15(ctx, val, len);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ctx->pad.type = RSAES_PKCSV15_TLS;
    return CRYPT_SUCCESS;
}

static int32_t SetRsaPad(CRYPT_RSA_Ctx *ctx, const void *val, uint32_t len)
{
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(int32_t)) {
        return CRYPT_INVALID_ARG;
    }

    int32_t pad = *(const int32_t *)val;
    if (pad < EMSA_PKCSV15 || pad > RSA_NO_PAD) {
        return CRYPT_INVALID_ARG;
    }

    ctx->pad.type = pad;
    return CRYPT_SUCCESS;
}

static int32_t RsaCommonCtrl(CRYPT_RSA_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    switch (opt) {
        case CRYPT_CTRL_GET_BITS:
            return GetUintCtrl(ctx, val, len, (GetUintCallBack)CRYPT_RSA_GetBits_ex);
        case CRYPT_CTRL_GET_SECBITS:
            return GetUintCtrl(ctx, val, len, (GetUintCallBack)CRYPT_RSA_GetSecBits_ex);
        case CRYPT_CTRL_GET_PUBKEY_LEN:
        case CRYPT_CTRL_GET_PRVKEY_LEN:
            return GetUintCtrl(ctx, val, len, (GetUintCallBack)RSAGetKeyLen);
        default:
            return CRYPT_RSA_CTRL_NOT_SUPPORT_ERROR;
    }
}

static int32_t CRYPT_RSA_Ctrl(CRYPT_RSA_Ctx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    switch (opt) {
        case CRYPT_CTRL_SET_RSA_EMSA_PKCSV15:
            return SetEmsaPkcsV15(ctx, val, len);
        case CRYPT_CTRL_SET_RSA_EMSA_PSS:
            return RsaSetPss(ctx, val);
        case CRYPT_CTRL_SET_RSA_SALT:
            return SetSalt(ctx, val, len);
        case CRYPT_CTRL_GET_RSA_SALTLEN:
            return GetSaltLen(ctx, val, len);
        case CRYPT_CTRL_GET_RSA_PADDING:
            return GetPadding(ctx, val, len);
        case CRYPT_CTRL_GET_RSA_MD:
            return GetMd(ctx, val, len);
        case CRYPT_CTRL_GET_RSA_MGF:
            return GetMgf(ctx, val, len);
        case CRYPT_CTRL_SET_RSA_RSAES_OAEP:
            return RsaSetOaep(ctx, val);
        case CRYPT_CTRL_SET_RSA_OAEP_LABEL:
            return SetOaepLabel(ctx, val, len);
        case CRYPT_CTRL_SET_RSA_RSAES_PKCSV15:
            return SetRsaesPkcsV15(ctx, val, len);
        case CRYPT_CTRL_SET_RSA_RSAES_PKCSV15_TLS:
            return SetRsaesPkcsV15Tls(ctx, val, len);
        case CRYPT_CTRL_SET_NO_PADDING:
            ctx->pad.type = RSA_NO_PAD;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_SET_RSA_PADDING:
            return SetRsaPad(ctx, val, len);
        case CRYPT_CTRL_GET_SIGNLEN:
            return GetUintCtrl(ctx, val, len, (GetUintCallBack)CRYPT_RSA_GetSignLen_ex);
        case CRYPT_PARAM_SDF_KEY_INDEX:
            if (val == NULL || len != sizeof(uint32_t)) {
                return CRYPT_INVALID_ARG;
            }
            ctx->KeyIndex = *(uint32_t *)val;
            return CRYPT_SUCCESS;
        default:
            return RsaCommonCtrl(ctx, opt, val, len);
    }
}

static bool IsExistPrvKeyParams(const BSL_Param *params)
{
    const BSL_Param *d = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_D);
    const BSL_Param *n = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_N);
    const BSL_Param *p = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_P);
    const BSL_Param *q = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_Q);
    const BSL_Param *dp = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_DP);
    const BSL_Param *dq = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_DQ);
    const BSL_Param *qInv = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_QINV);
    return n != NULL && d != NULL && (PARAMISNULL(p) == PARAMISNULL(q)) &&
        (PARAMISNULL(dp) == PARAMISNULL(dq)) && PARAMISNULL(dq) == PARAMISNULL(qInv);
}

static bool IsExistPubKeyParams(const BSL_Param *params)
{
    const BSL_Param *e = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_E);
    const BSL_Param *n = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_N);
    return e != NULL && n != NULL;
}

static bool IsExistRsaParam(const BSL_Param *params)
{
    const BSL_Param *bits = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_BITS);
    const BSL_Param *e = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_E);
    return bits != NULL && e != NULL;
}

static int32_t CRYPT_RSA_Import(CRYPT_RSA_Ctx *ctx, const BSL_Param *params)
{
    int32_t ret = CRYPT_SUCCESS;

    /* Check for dedicated KeyIndex parameter first */
    const BSL_Param *keyIdx = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_SDF_KEY_INDEX);
    if (keyIdx != NULL && keyIdx->value != NULL && keyIdx->valueLen == sizeof(uint32_t)) {
        ctx->KeyIndex = *(const uint32_t *)keyIdx->value;
    }

    if (IsExistPrvKeyParams(params)) {
        ret = CRYPT_RSA_SetPrvKeyEx(ctx, params);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }
    if (IsExistPubKeyParams(params)) {
        ret = CRYPT_RSA_SetPubKeyEx(ctx, params);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }
    if (IsExistRsaParam(params)) {
        ret = CRYPT_RSA_SetParaEx(ctx, params);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }
    const BSL_Param *mdIdParam = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_MD_ID);
    const BSL_Param *mgf1IdParam = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_MGF1_ID);
    const BSL_Param *saltLenParam = BSL_PARAM_FindConstParam(params, CRYPT_PARAM_RSA_SALTLEN);
    if (mdIdParam != NULL && mgf1IdParam != NULL && saltLenParam != NULL) {
        ret = CRYPT_RSA_Ctrl(ctx, CRYPT_CTRL_SET_RSA_EMSA_PSS, (void *)(uintptr_t)params, 0);
    } else if (mdIdParam != NULL && mdIdParam->valueType == BSL_PARAM_TYPE_INT32 && mdIdParam->value != NULL) {
        int32_t mdId = *(int32_t *)mdIdParam->value;
        ret = CRYPT_RSA_Ctrl(ctx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &mdId, sizeof(mdId));
    }
    return ret;
}

static void InitRsaPubKeyParams(BSL_Param *params, uint32_t *index, uint8_t *buffer, uint32_t len)
{
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_E,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_N,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
}

static void InitRsaPrvKeyParams(BSL_Param *params, uint32_t *index, uint8_t *buffer, uint32_t len)
{
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_D,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_P,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_Q,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_DP,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_DQ,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_QINV,
        BSL_PARAM_TYPE_OCTETS, buffer + ((*index) * len), len);
    (*index)++;
}

static void ExportRsaPssParams(const CRYPT_RSA_Ctx *ctx, BSL_Param *params, uint32_t *index)
{
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_MD_ID,
        BSL_PARAM_TYPE_UINT32, (void *)(uintptr_t)&ctx->pad.para.pss.mdId, sizeof(uint32_t));
    params[(*index)++].useLen = sizeof(uint32_t);
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_MGF1_ID,
        BSL_PARAM_TYPE_UINT32, (void *)(uintptr_t)&ctx->pad.para.pss.mgfId, sizeof(uint32_t));
    params[(*index)++].useLen = sizeof(uint32_t);
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_SALTLEN,
        BSL_PARAM_TYPE_UINT32, (void *)(uintptr_t)&ctx->pad.para.pss.saltLen, sizeof(uint32_t));
    params[(*index)++].useLen = sizeof(uint32_t);
}

static void ExportRsaPkcsParams(const CRYPT_RSA_Ctx *ctx, BSL_Param *params, uint32_t *index)
{
    (void)BSL_PARAM_InitValue(&params[*index], CRYPT_PARAM_RSA_MD_ID,
        BSL_PARAM_TYPE_UINT32, (void *)(uintptr_t)&ctx->pad.para.pkcsv15.mdId, sizeof(uint32_t));
    params[(*index)++].useLen = sizeof(uint32_t);
}

static int32_t CRYPT_RSA_Export(const CRYPT_RSA_Ctx *ctx, BSL_Param *params)
{
    if (ctx == NULL || params == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t index = 1;
    void *args = NULL;
    CRYPT_EAL_ProcessFuncCb processCb = NULL;
    uint32_t keyBits = CRYPT_RSA_GetBits_ex(ctx);
    if (keyBits == 0) {
        return CRYPT_RSA_NO_KEY_INFO;
    }
    uint32_t bytes = BN_BITS_TO_BYTES(keyBits);
    uint32_t keyIndex = ctx->KeyIndex;
    BSL_Param rsaParams[14] = {
        {CRYPT_PARAM_RSA_BITS, BSL_PARAM_TYPE_UINT32, &keyBits, sizeof(uint32_t), sizeof(uint32_t)},
        {0}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, {0}, BSL_PARAM_END};
    int32_t ret = CRYPT_GetPkeyProcessParams_ex(params, &processCb, &args);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint8_t *buffer = BSL_SAL_Calloc(1, keyBits * 8);
    if (buffer == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    if (ctx->KeyIndex != 0) {
        (void)BSL_PARAM_InitValue(&rsaParams[index], CRYPT_PARAM_SDF_KEY_INDEX,
            BSL_PARAM_TYPE_UINT32, &keyIndex, sizeof(keyIndex));
        rsaParams[index].useLen = sizeof(keyIndex);
        index++;
    }
    if (ctx->PublicKey != NULL) {
        InitRsaPubKeyParams(rsaParams, &index, buffer, bytes);
        ret = CRYPT_RSA_GetPubKeyEx(ctx, rsaParams);
        if (ret != CRYPT_SUCCESS) {
            BSL_SAL_Free(buffer);
            return ret;
        }
    }
    if (ctx->PrivateKey != NULL) {
        InitRsaPrvKeyParams(rsaParams, &index, buffer, bytes);
        ret = CRYPT_RSA_GetPrvKeyEx(ctx, rsaParams);
        if (ret != CRYPT_SUCCESS) {
            BSL_SAL_Free(buffer);
            return ret;
        }
    }
    if (ctx->pad.type == EMSA_PSS) {
        ExportRsaPssParams(ctx, rsaParams, &index);
    } else if (ctx->pad.type == EMSA_PKCSV15) {
        ExportRsaPkcsParams(ctx, rsaParams, &index);
    }
    for (uint32_t i = 0; i < index; i++) {
        rsaParams[i].valueLen = rsaParams[i].useLen;
    }
    ret = processCb(rsaParams, args);
    BSL_SAL_Free(buffer);
    return ret;
}

const CRYPT_EAL_Func g_EalKeyMgmtRsa[] = {
    {CRYPT_EAL_IMPLPKEYMGMT_NEWCTX, (CRYPT_EAL_ImplPkeyMgmtNewCtx)CRYPT_RSA_NewCtxEx},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPARAM, (CRYPT_EAL_ImplPkeyMgmtSetParam)CRYPT_RSA_SetParaEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GENKEY, (CRYPT_EAL_ImplPkeyMgmtGenKey)CRYPT_RSA_Gen},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPRV, (CRYPT_EAL_ImplPkeyMgmtSetPrv)CRYPT_RSA_SetPrvKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_SETPUB, (CRYPT_EAL_ImplPkeyMgmtSetPub)CRYPT_RSA_SetPubKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPRV, (CRYPT_EAL_ImplPkeyMgmtGetPrv)CRYPT_RSA_GetPrvKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_GETPUB, (CRYPT_EAL_ImplPkeyMgmtGetPub)CRYPT_RSA_GetPubKeyEx},
    {CRYPT_EAL_IMPLPKEYMGMT_DUPCTX, (CRYPT_EAL_ImplPkeyMgmtDupCtx)CRYPT_RSA_DupCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_CHECK, (CRYPT_EAL_ImplPkeyMgmtCheck)CRYPT_RSA_Check},
    {CRYPT_EAL_IMPLPKEYMGMT_COMPARE, (CRYPT_EAL_ImplPkeyMgmtCompare)CRYPT_RSA_Cmp},
    {CRYPT_EAL_IMPLPKEYMGMT_CTRL, (CRYPT_EAL_ImplPkeyMgmtCtrl)CRYPT_RSA_Ctrl},
    {CRYPT_EAL_IMPLPKEYMGMT_FREECTX, (CRYPT_EAL_ImplPkeyMgmtFreeCtx)CRYPT_RSA_FreeCtx},
    {CRYPT_EAL_IMPLPKEYMGMT_IMPORT, (CRYPT_EAL_ImplPkeyMgmtImport)CRYPT_RSA_Import},
    {CRYPT_EAL_IMPLPKEYMGMT_EXPORT, (CRYPT_EAL_ImplPkeyMgmtExport)CRYPT_RSA_Export},
    CRYPT_EAL_FUNC_END,
};
