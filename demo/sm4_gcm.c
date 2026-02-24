/*
 * SM4-GCM demo: encrypt then decrypt a test message using SDF AuthEnc interface.
 *
 * Usage:
 *   export SDF_LIB_PATH=/path/to/libsdf.so
 *   ./sm4_gcm
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#include "crypt_eal_implprovider.h"
#include "crypt_eal_cipher.h"
#include "crypt_algid.h"
#include "bsl_err.h"
#include "bsl_sal.h"
#include "bsl_params.h"

#include "provider.h"

/* Helper: load provider */
extern int32_t CRYPT_EAL_ProviderInit(void *, BSL_Param *, CRYPT_EAL_Func *,
    CRYPT_EAL_Func **, void **);

static void hex_dump(const char *label, const uint8_t *buf, uint32_t len)
{
    printf("%s (%u bytes): ", label, len);
    for (uint32_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
}

int main(void)
{
    BSL_ERR_Init();

    /* --- Load provider --- */
    const char *libPath = getenv("SDF_LIB_PATH");
    if (libPath == NULL) {
        fprintf(stderr, "SDF_LIB_PATH not set\n");
        return 1;
    }

    CRYPT_EAL_LibCtx *libCtx = CRYPT_EAL_LibCtxNew();
    if (libCtx == NULL) {
        fprintf(stderr, "LibCtxNew failed\n");
        return 1;
    }

    BSL_Param provParams[2] = {
        {CRYPT_CTRL_LIB_PATH, BSL_PARAM_TYPE_OCTETS, (void *)libPath, strlen(libPath), 0},
        BSL_PARAM_END
    };
    int ret = CRYPT_EAL_ProviderLoad(libCtx, BSL_SAL_LIB_FMT_LIBSO, "SDFProv", provParams, NULL);
    if (ret != 0) {
        fprintf(stderr, "ProviderLoad failed: 0x%x\n", ret);
        CRYPT_EAL_LibCtxFree(libCtx);
        return 1;
    }

    /* --- Test data --- */
    uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    uint8_t iv[12] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
    };
    uint8_t aad[] = "SDF-Provider GCM Test AAD";
    uint8_t plaintext[] = "Hello, SM4-GCM authenticated encryption!";
    uint32_t ptLen = strlen((char *)plaintext);

    uint8_t ciphertext[256] = {0};
    uint8_t lastEncBuf[16]  = {0};
    uint8_t tag[16]         = {0};
    uint32_t ctLen = 0, lastEncLen = sizeof(lastEncBuf), tagLen = 16;

    printf("=== SM4-GCM Encryption ===\n");
    hex_dump("Key      ", key, sizeof(key));
    hex_dump("IV       ", iv,  sizeof(iv));
    hex_dump("AAD      ", aad, strlen((char *)aad));
    hex_dump("Plaintext", plaintext, ptLen);

    /* ---- ENCRYPT ---- */
    CRYPT_EAL_CipherCtx *encCtx =
        CRYPT_EAL_ProviderCipherNewCtx(libCtx, CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (encCtx == NULL) {
        fprintf(stderr, "CipherNewCtx (enc) failed\n");
        goto cleanup;
    }

    /* 1. Set AAD before InitCtx */
    ret = CRYPT_EAL_CipherCtrl(encCtx, CRYPT_CTRL_SET_AAD, aad, strlen((char *)aad));
    if (ret != 0) { fprintf(stderr, "SET_AAD failed: 0x%x\n", ret); goto cleanup_enc; }

    /* 2. InitCtx with key + IV, enc=true */
    ret = CRYPT_EAL_CipherInit(encCtx, key, sizeof(key), iv, sizeof(iv), true);
    if (ret != 0) { fprintf(stderr, "CipherInit (enc) failed: 0x%x\n", ret); goto cleanup_enc; }

    /* 3. Update (encrypt) */
    ctLen = sizeof(ciphertext);
    ret = CRYPT_EAL_CipherUpdate(encCtx, plaintext, ptLen, ciphertext, &ctLen);
    if (ret != 0) { fprintf(stderr, "CipherUpdate (enc) failed: 0x%x\n", ret); goto cleanup_enc; }

    /* 4. Final - also captures remaining bytes + tag internally */
    lastEncLen = sizeof(lastEncBuf);
    ret = CRYPT_EAL_CipherFinal(encCtx, lastEncBuf, &lastEncLen);
    if (ret != 0) { fprintf(stderr, "CipherFinal (enc) failed: 0x%x\n", ret); goto cleanup_enc; }
    /* Append last enc bytes (usually 0 for GCM stream mode) */
    memcpy(ciphertext + ctLen, lastEncBuf, lastEncLen);
    ctLen += lastEncLen;

    /* 5. Get Tag */
    ret = CRYPT_EAL_CipherCtrl(encCtx, CRYPT_CTRL_GET_TAG, tag, tagLen);
    if (ret != 0) { fprintf(stderr, "GET_TAG failed: 0x%x\n", ret); goto cleanup_enc; }

    hex_dump("Ciphertext", ciphertext, ctLen);
    hex_dump("Tag       ", tag,        tagLen);

    CRYPT_EAL_CipherFreeCtx(encCtx);
    encCtx = NULL;

    /* ---- DECRYPT ---- */
    printf("\n=== SM4-GCM Decryption ===\n");

    uint8_t decrypted[256] = {0};
    uint32_t decLen = 0, lastDecLen = 0;

    CRYPT_EAL_CipherCtx *decCtx =
        CRYPT_EAL_ProviderCipherNewCtx(libCtx, CRYPT_CIPHER_SM4_GCM, "provider=SDFProv");
    if (decCtx == NULL) {
        fprintf(stderr, "CipherNewCtx (dec) failed\n");
        goto cleanup;
    }

    /* 1. Set expected Tag before InitCtx (SM4-GCM specific) */
    ret = CRYPT_EAL_CipherCtrl(decCtx, CRYPT_CTRL_SET_TAG, tag, tagLen);
    if (ret != 0) { fprintf(stderr, "SET_TAG failed: 0x%x\n", ret); goto cleanup_dec; }

    /* 2. Set AAD before InitCtx */
    ret = CRYPT_EAL_CipherCtrl(decCtx, CRYPT_CTRL_SET_AAD, aad, strlen((char *)aad));
    if (ret != 0) { fprintf(stderr, "SET_AAD (dec) failed: 0x%x\n", ret); goto cleanup_dec; }

    /* 3. InitCtx with same key + IV, enc=false */
    ret = CRYPT_EAL_CipherInit(decCtx, key, sizeof(key), iv, sizeof(iv), false);
    if (ret != 0) { fprintf(stderr, "CipherInit (dec) failed: 0x%x\n", ret); goto cleanup_dec; }

    /* 4. Update (decrypt) */
    decLen = sizeof(decrypted);
    ret = CRYPT_EAL_CipherUpdate(decCtx, ciphertext, ctLen, decrypted, &decLen);
    if (ret != 0) { fprintf(stderr, "CipherUpdate (dec) failed: 0x%x\n", ret); goto cleanup_dec; }

    /* 5. Final - device verifies tag internally */
    lastDecLen = sizeof(decrypted) - decLen;
    ret = CRYPT_EAL_CipherFinal(decCtx, decrypted + decLen, &lastDecLen);
    if (ret != 0) { fprintf(stderr, "CipherFinal (dec) / tag verification FAILED: 0x%x\n", ret); goto cleanup_dec; }
    decLen += lastDecLen;

    hex_dump("Decrypted", decrypted, decLen);

    /* Verify */
    if (decLen == ptLen && memcmp(decrypted, plaintext, ptLen) == 0) {
        printf("\n[PASS] Plaintext matches!\n");
    } else {
        printf("\n[FAIL] Plaintext mismatch!\n");
    }

cleanup_dec:
    CRYPT_EAL_CipherFreeCtx(decCtx);
    goto cleanup;

cleanup_enc:
    CRYPT_EAL_CipherFreeCtx(encCtx);

cleanup:
    CRYPT_EAL_LibCtxFree(libCtx);
    BSL_ERR_DeInit();
    return ret;
}
