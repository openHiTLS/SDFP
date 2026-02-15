#include <string.h>
#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"
#include "bsl_sal.h"

#include "sm2_local.h"
#include "provider.h"
#include "bsl_err.h"
#include "sdfp_errno.h"

/* Field-by-field conversion helpers (same as in sm2_keymgmt.c / sm2_sign.c) */
static void EccPubKeyToSdf(const EccPubKey *src, ECCrefPublicKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static void ToEccPubKey(const ECCrefPublicKey *src, EccPubKey *dst)
{
    dst->bits = src->bits;
    memcpy(dst->x, src->x, sizeof(dst->x));
    memcpy(dst->y, src->y, sizeof(dst->y));
}

static int32_t CRYPT_SM2_KapComputeKey(SDFP_SM2_Ctx *selfCtx, const SDFP_SM2_Ctx *peerCtx,
    uint8_t *out, uint32_t *outlen)
{
    int32_t ret;

    if (selfCtx == NULL || peerCtx == NULL || out == NULL || outlen == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (*outlen < sizeof(void *)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SM2_BUFF_LEN_NOT_ENOUGH);
        return CRYPT_SM2_BUFF_LEN_NOT_ENOUGH;
    }

    if (selfCtx->keyUsage != KEY_USAGE_EXCH) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return CRYPT_NOT_SUPPORT;
    }

    void *hKeyHandle = NULL;

    if (selfCtx->server == 1) {
        /* Sponsor: SDF_GenerateKeyWithECC
         * Need: peerCtx->userId (responseID), peerCtx->publicKey, peerCtx->tmpPubKey
         * Need: selfCtx->hAgreementHandle (from GENKEY step)
         */
        if (selfCtx->hAgreementHandle == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_SM2_NO_PRVKEY);
            return CRYPT_SM2_NO_PRVKEY;
        }
        if (peerCtx->publicKey == NULL || peerCtx->tmpPubKey == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_SM2_NO_PUBKEY);
            return CRYPT_SM2_NO_PUBKEY;
        }
        ECCrefPublicKey sdfPeerPub = {0};
        ECCrefPublicKey sdfPeerTmpPub = {0};
        EccPubKeyToSdf(peerCtx->publicKey, &sdfPeerPub);
        EccPubKeyToSdf(peerCtx->tmpPubKey, &sdfPeerTmpPub);

        ret = SDF_DL_GenerateKeyWithECC(selfCtx->hSessionHandle,
                (unsigned char *)peerCtx->userId, peerCtx->userIdLen,
                &sdfPeerPub, &sdfPeerTmpPub,
                selfCtx->hAgreementHandle, &hKeyHandle);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_KEY_EXCHANGE;
        }
        selfCtx->hAgreementHandle = NULL;  /* consumed */
    } else {
        /* Responder: SDF_GenerateAgreementDataAndKeyWithECC
         * Need: selfCtx->keyIndex, selfCtx->userId (responseID)
         * Need: peerCtx->userId (sponsorID), peerCtx->publicKey, peerCtx->tmpPubKey
         * Output: self public key, self tmp public key, key handle
         */
        if (peerCtx->publicKey == NULL || peerCtx->tmpPubKey == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_SM2_NO_PUBKEY);
            return CRYPT_SM2_NO_PUBKEY;
        }
        ECCrefPublicKey sdfSponsorPub = {0};
        ECCrefPublicKey sdfSponsorTmpPub = {0};
        ECCrefPublicKey sdfSelfPub = {0};
        ECCrefPublicKey sdfSelfTmpPub = {0};
        EccPubKeyToSdf(peerCtx->publicKey, &sdfSponsorPub);
        EccPubKeyToSdf(peerCtx->tmpPubKey, &sdfSponsorTmpPub);

        ret = SDF_DL_GenerateAgreementDataAndKeyWithECC(selfCtx->hSessionHandle,
                selfCtx->keyIndex, 128,
                selfCtx->userId, selfCtx->userIdLen,       /* responseID */
                (unsigned char *)peerCtx->userId, peerCtx->userIdLen,  /* sponsorID */
                &sdfSponsorPub, &sdfSponsorTmpPub,
                &sdfSelfPub, &sdfSelfTmpPub, &hKeyHandle);
        if (ret != SDR_OK) {
            BSL_ERR_PUSH_ERROR(ret);
            return SDFP_ERR_KEY_EXCHANGE;
        }

        /* Save self public key if not set */
        if (selfCtx->publicKey == NULL) {
            EccPubKey *pubKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
            if (pubKey == NULL) {
                (void)SDF_DL_DestroyKey(selfCtx->hSessionHandle, hKeyHandle);
                return CRYPT_MEM_ALLOC_FAIL;
            }
            ToEccPubKey(&sdfSelfPub, pubKey);
            selfCtx->publicKey = pubKey;
        }
        /* Save self ephemeral public key */
        EccPubKey *tmpKey = BSL_SAL_Calloc(1u, sizeof(EccPubKey));
        if (tmpKey == NULL) {
            (void)SDF_DL_DestroyKey(selfCtx->hSessionHandle, hKeyHandle);
            return CRYPT_MEM_ALLOC_FAIL;
        }
        ToEccPubKey(&sdfSelfTmpPub, tmpKey);
        BSL_SAL_Free(selfCtx->tmpPubKey);
        selfCtx->tmpPubKey = tmpKey;
    }

    memcpy(out, &hKeyHandle, sizeof(void *));
    *outlen = sizeof(void *);
    return CRYPT_SUCCESS;
}

const CRYPT_EAL_Func g_EalExchSm2[] = {
    {CRYPT_EAL_IMPLPKEYEXCH_EXCH, (CRYPT_EAL_ImplPkeyExch)CRYPT_SM2_KapComputeKey},
    CRYPT_EAL_FUNC_END
};
