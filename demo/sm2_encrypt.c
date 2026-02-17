#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bsl_params.h"
#include "crypt_errno.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"
#include "provider.h"

static int Provider_Init(void)
{
    CRYPT_EAL_ProvMgrCtx *mgrCtx = NULL;
    const char *sdfLibPath = getenv("SDF_LIB_PATH");
    const char *sdfPass = getenv("SDF_KEY_PASS");
    BSL_Param params[] = {{0}, {0}, BSL_PARAM_END};
    uint32_t index = 0;
    int32_t ret = -1;

    if (sdfLibPath == NULL || sdfLibPath[0] == '\0') {
        printf("SDF_LIB_PATH is empty, please export SDF_LIB_PATH=/path/to/libsdf.so\n");
        goto err;
    }

    (void)BSL_PARAM_InitValue(&params[index], CRYPT_CTRL_LIB_PATH, BSL_PARAM_TYPE_OCTETS,
        (void *)sdfLibPath, (uint32_t)strlen(sdfLibPath));
    index++;
    if (sdfPass != NULL && sdfPass[0] != '\0') {
        (void)BSL_PARAM_InitValue(&params[index], CRYPT_CTRL_PASS, BSL_PARAM_TYPE_OCTETS,
            (void *)sdfPass, (uint32_t)strlen(sdfPass));
    }
    
    ret = CRYPT_EAL_ProviderSetLoadPath(NULL, "./");
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_ProviderSetLoadPath error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_ProviderLoad(NULL, BSL_SAL_LIB_FMT_LIBSO, "SDFProv", params, &mgrCtx);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_ProviderLoad error, ret = %08x\n", ret);
        goto err;
    }

    ret = 0;
err:
    return ret;
}

static int SM2_Encrypt(uint8_t *pubkey, uint32_t publen,
                       uint8_t *msg, uint32_t msglen,
                       uint8_t *cipher, uint32_t *cipherlen,
                       int32_t buildin)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPub pub = {0};
    int32_t rv = -1, ret;

    if (buildin) {
        ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_SM2);
        if (ctx == NULL) {
            printf("CRYPT_EAL_PkeyNewCtx error");
            goto err;
        }
    } else {
        ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=SDFProv");
        if (ctx == NULL) {
            printf("CRYPT_EAL_ProviderPkeyNewCtx error\n");
            goto err;
        }
    }

    pub.id = CRYPT_PKEY_SM2;
    pub.key.eccPub.data = pubkey;
    pub.key.eccPub.len = publen;

    ret = CRYPT_EAL_PkeySetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPub error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyEncrypt(ctx, msg, msglen, cipher, cipherlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyEncrypt error, ret = %08x\n", ret);
        goto err;
    }

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int SM2_ExportPubKey_With_KeyIndex(uint32_t keyindex,
								          uint8_t *pubkey, uint32_t *publen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    CRYPT_EAL_PkeyPub pub = {0};
    uint8_t prvkey[32] = {0};
    int32_t rv = -1, ret;

    // use prvkey with leading 0x00 as key index
    memset(&prvkey, 0x00, sizeof(prvkey));
    prvkey[sizeof(prvkey) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_SM2;
    prv.key.eccPrv.data = prvkey;
    prv.key.eccPrv.len = sizeof(prvkey);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }

    pub.id = CRYPT_PKEY_SM2;
    pub.key.eccPub.data = pubkey;
    pub.key.eccPub.len = *publen;

    ret = CRYPT_EAL_PkeyGetPub(ctx, &pub);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyGetPub error, ret = %08x\n", ret);
        goto err;
    }
    *publen = pub.key.eccPub.len;

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int SM2_Encrypt_With_KeyIndex(uint32_t keyindex,
                                     uint8_t *msg, uint32_t msglen,
                                     uint8_t *cipher, uint32_t *cipherlen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    uint8_t prvkey[32] = {0};
    int32_t rv = -1, ret;

    // use prvkey with leading 0x00 as key index
    memset(&prvkey, 0x00, sizeof(prvkey));
    prvkey[sizeof(prvkey) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_SM2;
    prv.key.eccPrv.data = prvkey;
    prv.key.eccPrv.len = sizeof(prvkey);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyEncrypt(ctx, msg, msglen, cipher, cipherlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyEncrypt error, ret = %08x\n", ret);
        goto err;
    }

    rv = 0;
err:
    CRYPT_EAL_PkeyFreeCtx(ctx);
    return rv;
}

static int SM2_Decrypt_With_KeyIndex(uint32_t keyindex,
                                     uint8_t *cipher, uint32_t cipherlen,
                                     uint8_t *plain, uint32_t *plainlen)
{
    CRYPT_EAL_PkeyCtx *ctx = NULL;
    CRYPT_EAL_PkeyPrv prv = {0};
    uint8_t prvkey[32] = {0};
    int32_t rv = -1, ret;

    // use prvkey with leading 0x00 as key index
    memset(&prvkey, 0x00, sizeof(prvkey));
    prvkey[sizeof(prvkey) - 1] = keyindex;

    ctx = CRYPT_EAL_ProviderPkeyNewCtx(NULL, CRYPT_PKEY_SM2, CRYPT_EAL_PKEY_CIPHER_OPERATE, "provider=SDFProv");
    if (ctx == NULL) {
        printf("CRYPT_EAL_ProviderPkeyNewCtx error");
        goto err;
    }

    prv.id = CRYPT_PKEY_SM2;
    prv.key.eccPrv.data = prvkey;
    prv.key.eccPrv.len = sizeof(prvkey);

    ret = CRYPT_EAL_PkeySetPrv(ctx, &prv);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeySetPrv error, ret = %08x\n", ret);
        goto err;
    }

    ret = CRYPT_EAL_PkeyDecrypt(ctx, cipher, cipherlen, plain, plainlen);
    if (ret != CRYPT_SUCCESS) {
        printf("CRYPT_EAL_PkeyDecrypt error, ret = %08x\n", ret);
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
    uint8_t pubkey[65] = {0};
    uint32_t publen = sizeof(pubkey);

    uint8_t msg[] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    };
    uint32_t msglen = sizeof(msg);

    uint8_t cipher[256] = {0};
    uint32_t cipherlen = sizeof(cipher);
    
    uint8_t plain[256] = {0};
    uint32_t plainlen = sizeof(plain);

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

    /* Test, encrypt and decrypt with keyindex, the key 
     * corresponding to the keyindex must be generated first. */
    uint32_t keyindex = 10;
    
    cipherlen = sizeof(cipher);
    ret = SM2_Encrypt_With_KeyIndex(keyindex, msg, msglen, cipher, &cipherlen);
    if (ret != 0)
        goto err;

    plainlen = sizeof(plain);
    ret = SM2_Decrypt_With_KeyIndex(keyindex, cipher, cipherlen, plain, &plainlen);
    if (ret != 0)
        goto err;
    if (plainlen != msglen || 0 != memcmp(plain, msg, msglen))
        goto err;

    // cross-validation with built-in algorithms of hitls
    publen = sizeof(pubkey);
    ret = SM2_ExportPubKey_With_KeyIndex(keyindex, pubkey, &publen);
    if (ret != 0)
        goto err;

    cipherlen = sizeof(cipher);
    ret = SM2_Encrypt(pubkey, publen, msg, msglen, cipher, &cipherlen, 1);
    if (ret != 0)
        goto err;
    
    plainlen = sizeof(plain);
    ret = SM2_Decrypt_With_KeyIndex(keyindex, cipher, cipherlen, plain, &plainlen);
    if (ret != 0)
        goto err;
    if (plainlen != msglen || 0 != memcmp(plain, msg, msglen))
        goto err;

    printf("sm2 encrypt/decrypt success\n");
    rv = 0;
err:
    return rv;
}
