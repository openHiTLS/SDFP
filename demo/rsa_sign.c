#include <stdio.h>
#include <string.h>

#include "crypt_errno.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"

static int Provider_Init(void)
{
    CRYPT_EAL_ProvMgrCtx *mgrCtx = NULL;
    int32_t ret = -1;

    ret = CRYPT_EAL_ProviderSetLoadPath(NULL, "./");
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_ProviderSetLoadPath error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_ProviderLoad(NULL, BSL_SAL_LIB_FMT_LIBSO, "SDFProv", NULL, &mgrCtx);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_ProviderLoad error, ret = %08x\n", ret);
        goto err;
    }

    ret = 0;
err:
    return ret;
}

static int RSA_Verify(uint32_t bits,
                      uint8_t *n, uint8_t *e,
                      uint8_t *msg, uint32_t msglen,
                      uint8_t *sign, uint32_t signlen,
                      int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPub pub = {0};
    uint32_t bytes = (bits + 7) / 8;
    int32_t pkcsv15 = CRYPT_MD_SHA256;
    int32_t rv = -1, ret;

    if (buildin) {
        ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA);
        if (ctx == NULL) {
            printf("CRYPT_EAL_PkeyNewCtx error");
            goto err;
        }
    } else {
        ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=SDFProv");
        if (ctx == NULL) {
            printf("CRYPT_EAL_ProviderPkeyNewCtx error\n");
            goto err;
        }
    }
    
    pub.id = CRYPT_PKEY_RSA;
    pub.key.rsaPub.n = n;
    pub.key.rsaPub.e = e;

    pub.key.rsaPub.nLen = bytes;
    pub.key.rsaPub.eLen = bytes;

    ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPub error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15));
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyCtrl error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SHA256, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyVerify error, ret = %08x\n", ret);
        goto err;
    }

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int RSA_ExportPubKey_With_KeyIndex(uint32_t keyindex,
                                          uint8_t *n, uint32_t *nLen,
                                          uint8_t *e, uint32_t *eLen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    CRYPT_EAL_PkeyPub pub = {0};
    uint8_t tmpn[32] = {0};
    uint8_t tmpd[32] = {0};
    int32_t rv = -1, ret;

    // use n with leading 0x00 as key index
    memset(&tmpn, 0x00, sizeof(tmpn));
    tmpn[sizeof(tmpn) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_RSA;
    prv.key.rsaPrv.n = tmpn;
    prv.key.rsaPrv.d = tmpd;

    prv.key.rsaPrv.nLen = sizeof(tmpn);
    prv.key.rsaPrv.dLen = sizeof(tmpd);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }

    pub.id = CRYPT_PKEY_RSA;
    pub.key.rsaPub.n = n;
    pub.key.rsaPub.e = e;

    pub.key.rsaPub.nLen = *nLen;
    pub.key.rsaPub.eLen = *eLen;

    ret = CRYPT_EAL_PkeyGetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyGetPub error, ret = %08x\n", ret);
        goto err;
    }
    *nLen = pub.key.rsaPub.nLen;
    *eLen = pub.key.rsaPub.eLen;

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int RSA_Sign_With_KeyIndex(uint32_t keyindex,
								  uint8_t *msg, uint32_t msglen,
								  uint8_t *sign, uint32_t *signlen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    int32_t pkcsv15 = CRYPT_MD_SHA256;
    uint8_t tmpn[32] = {0};
    uint8_t tmpd[32] = {0};
    int32_t rv = -1, ret;

    // use n with leading 0x00 as key index
    memset(&tmpn, 0x00, sizeof(tmpn));
    tmpn[sizeof(tmpn) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_RSA;
    prv.key.rsaPrv.n = tmpn;
    prv.key.rsaPrv.d = tmpd;
    
    prv.key.rsaPrv.nLen = sizeof(tmpn);
    prv.key.rsaPrv.dLen = sizeof(tmpd);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }
    
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15));
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyCtrl error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SHA256, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySign error, ret = %08x\n", ret);
        goto err;
    }

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int RSA_Verify_With_KeyIndex(uint32_t keyindex,
									uint8_t *msg, uint32_t msglen,
									uint8_t *sign, uint32_t signlen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    int32_t pkcsv15 = CRYPT_MD_SHA256;
    uint8_t tmpn[32] = {0};
    uint8_t tmpd[32] = {0};
    int32_t rv = -1, ret;

    // use n with leading 0x00 as key index
    memset(&tmpn, 0x00, sizeof(tmpn));
    tmpn[sizeof(tmpn) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_RSA, CRYPT_EAL_PKEY_SIGN_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_RSA;
    prv.key.rsaPrv.n = tmpn;
    prv.key.rsaPrv.d = tmpd;
    
    prv.key.rsaPrv.nLen = sizeof(tmpn);
    prv.key.rsaPrv.dLen = sizeof(tmpd);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }
    
    ret = CRYPT_EAL_PkeyCtrl(ctx, CRYPT_CTRL_SET_RSA_EMSA_PKCSV15, &pkcsv15, sizeof(pkcsv15));
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyCtrl error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SHA256, msg, msglen, sign, signlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyVerify error, ret = %08x\n", ret);
        goto err;
    }

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

int main(void)
{
    int32_t rv = -1, ret;
    uint8_t n[1024] = {0}, e[1024] = {0};

    uint8_t msg[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    };
    uint32_t msglen = sizeof(msg);

    uint8_t sign[1024] = {0};
    uint32_t signlen = sizeof(sign);

    ret = Provider_Init();
    if (ret != 0) {
        goto err;
    }
  
    // RandInit is necessary for the build-in algorithm of hitls
    ret = CRYPT_EAL_RandInit(CRYPT_RAND_AES256_CTR, NULL, NULL, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_RandInit error, ret = %08x\n", ret);
        goto err;
    }

    /* Test, sign and verify with keyindex, the key 
     * corresponding to the keyindex must be generated first. */
    uint32_t keyindex = 11;
    uint32_t nLen = sizeof(n);
    uint32_t eLen = sizeof(e);
    
    signlen = sizeof(sign);
    ret = RSA_Sign_With_KeyIndex(keyindex, msg, msglen, sign, &signlen);
    if (ret != 0)
        goto err;

    ret = RSA_Verify_With_KeyIndex(keyindex, msg, msglen, sign, signlen);
    if (ret != 0)
        goto err;

    // cross-validation with built-in algorithms of hitls
    ret = RSA_ExportPubKey_With_KeyIndex(keyindex, n, &nLen, e, &eLen);
    if (ret != 0)
        goto err;

    ret = RSA_Verify(nLen * 8, n, e,
                     msg, msglen, sign, signlen, 1);
    if (ret != 0)
        goto err;

    printf("rsa sign/verify success\n");
    rv = 0;
err:
    return rv;
}
