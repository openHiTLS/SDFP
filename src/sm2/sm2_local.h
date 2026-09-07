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

#ifndef SM2_LOCAL_H
#define SM2_LOCAL_H

#include <string.h>

#include "crypt_errno.h"
#include "sdf_dl.h"
#include "sdfp.h"
#include "sdfp_errno.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define SM2_MAX_ID_BITS 65535
#define SM2_MAX_ID_LENGTH (SM2_MAX_ID_BITS / 8)
#define SM3_MD_SIZE 32
#define SM2_POINT_SINGLE_COORDINATE_LEN 32
#define SM2_POINT_COORDINATE_LEN 65

typedef struct {
    unsigned int bits;
    unsigned char x[ECCref_MAX_LEN];
    unsigned char y[ECCref_MAX_LEN];
} EccPubKey;

typedef struct {
    unsigned int bits;
    unsigned char K[ECCref_MAX_LEN];
} EccPrvKey;

static inline void SDFP_SM2_EccPubKeyToSdf(const EccPubKey *src, ECCrefPublicKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static inline void SDFP_SM2_SdfPubKeyToEcc(const ECCrefPublicKey *src, EccPubKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static inline void SDFP_SM2_EccPrvKeyToSdf(const EccPrvKey *src, ECCrefPrivateKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->K, src->K, sizeof(dst->K));
}

static inline void SDFP_SM2_SdfPrvKeyToEcc(const ECCrefPrivateKey *src, EccPrvKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->K, src->K, sizeof(dst->K));
}

typedef struct {
    int32_t keyIndex;
    uint32_t keyUsage;     /* KEY_USAGE_SIGN (default) or KEY_USAGE_ENC */
    EccPubKey *publicKey;
    EccPrvKey *privateKey;
    uint8_t *userId;   // User ID
    uint32_t userIdLen;   // the length of User ID

    void *hDeviceHandle;
    void *hSessionHandle;
    void *libCtx;          /* openHiTLS library context from provider */

    uint8_t *pass;       /* SDF key password; NULL means not configured */
    uint32_t passLen;

    /* Key exchange state */
    int32_t server;             /* 1=sponsor(initiator), 0=responder(default) */
    EccPubKey *tmpPubKey;    /* Self ephemeral public key (output of GENKEY) */
    void *hAgreementHandle;     /* Sponsor only: SDF agreement handle */
} SDFP_SM2_Ctx;

static inline int32_t SDFP_SM2_GetPrivateKeyAccess(SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (ctx->keyIndex == SDFP_INVALID_KEY_INDEX) {
        return CRYPT_SM2_NO_PRVKEY;
    }
    if (ctx->pass == NULL || ctx->passLen == 0) {
        return SDFP_ERR_MISSING_KEY_PASS;
    }
    int ret = SDF_DL_GetPrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex, ctx->pass, ctx->passLen);
    return (ret == SDR_OK) ? CRYPT_SUCCESS : SDFP_ERR_GET_PRIV_ACCESS;
}

static inline int32_t SDFP_SM2_ReleasePrivateKeyAccess(SDFP_SM2_Ctx *ctx)
{
    if (ctx == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int ret = SDF_DL_ReleasePrivateKeyAccessRight(ctx->hSessionHandle, ctx->keyIndex);
    return (ret == SDR_OK) ? CRYPT_SUCCESS : SDFP_ERR_RELEASE_PRIV_ACCESS;
}

/**
 * @ingroup sm2
 * @brief sm2 Obtain the key length.
 *
 * @param ctx [IN] sm2 context structure
 *
 * @retval 0        The input is incorrect or the corresponding key structure does not contain valid key length.
 * @retval uint32_t Valid key length
 */
uint32_t CRYPT_SM2_GetBits_ex(const SDFP_SM2_Ctx *ctx);

/**
 * @ingroup sm2
 * @brief sm2 obtain the length of the signature data, in bytes.
 *
 * @param ctx [IN] sm2 context structure
 *
 * @retval 0        The input is incorrect or the corresponding key structure does not contain valid parameter data.
 * @retval uint32_t Length required for valid signature data
 */
uint32_t CRYPT_SM2_GetSignLen_ex(const SDFP_SM2_Ctx *ctx);

/**
 * @ingroup sm2
 * @brief sm2 get security bits
 *   
 * @param ctx [IN] sm2 Context structure
 *       
 * @retval security bits
 */
int32_t CRYPT_SM2_GetSecBits_ex(const SDFP_SM2_Ctx *ctx);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // SM2_LOCAL_H
