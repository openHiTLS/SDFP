#include <string.h>
#include <dlfcn.h>
#include <stdint.h>

#include "sdf_dl.h"
#include "sdfp_errno.h"
#include "bsl_err.h"

/* Function pointer types */
typedef int (*fn_OpenDevice)(void **);
typedef int (*fn_CloseDevice)(void *);
typedef int (*fn_OpenSession)(void *, void **);
typedef int (*fn_CloseSession)(void *);
typedef int (*fn_GenerateRandom)(void *, unsigned int, unsigned char *);
typedef int (*fn_GenerateKeyPair_ECC)(void *, unsigned int, unsigned int,
    ECCrefPublicKey *, ECCrefPrivateKey *);
typedef int (*fn_ExportSignPublicKey_ECC)(void *, unsigned int, ECCrefPublicKey *);
typedef int (*fn_ExportEncPublicKey_ECC)(void *, unsigned int, ECCrefPublicKey *);
typedef int (*fn_ExternalSign_ECC)(void *, unsigned int, ECCrefPrivateKey *,
    unsigned char *, unsigned int, ECCSignature *);
typedef int (*fn_ExternalVerify_ECC)(void *, unsigned int, ECCrefPublicKey *,
    unsigned char *, unsigned int, ECCSignature *);
typedef int (*fn_InternalSign_ECC)(void *, unsigned int, unsigned char *, unsigned int,
    ECCSignature *);
typedef int (*fn_InternalVerify_ECC)(void *, unsigned int, unsigned char *, unsigned int,
    ECCSignature *);
typedef int (*fn_ExternalEncrypt_ECC)(void *, unsigned int, ECCrefPublicKey *,
    unsigned char *, unsigned int, ECCCipher *);
typedef int (*fn_ExternalDecrypt_ECC)(void *, unsigned int, ECCrefPrivateKey *,
    ECCCipher *, unsigned char *, unsigned int *);
typedef int (*fn_InternalEncrypt_ECC)(void *, unsigned int, unsigned char *, unsigned int,
    ECCCipher *);
typedef int (*fn_InternalDecrypt_ECC)(void *, unsigned int, ECCCipher *, unsigned char *,
    unsigned int *);
typedef int (*fn_GetPrivateKeyAccessRight)(void *, unsigned int, unsigned char *, unsigned int);
typedef int (*fn_ReleasePrivateKeyAccessRight)(void *, unsigned int);
typedef int (*fn_HashInit)(void *, unsigned int, ECCrefPublicKey *, unsigned char *, unsigned int);
typedef int (*fn_HashUpdate)(void *, unsigned char *, unsigned int);
typedef int (*fn_HashFinal)(void *, unsigned char *, unsigned int *);
typedef int (*fn_GenerateKeyPair_RSA)(void *, unsigned int, RSArefPublicKey *, RSArefPrivateKey *);
typedef int (*fn_ExportSignPublicKey_RSA)(void *, unsigned int, RSArefPublicKey *);
typedef int (*fn_ExportEncPublicKey_RSA)(void *, unsigned int, RSArefPublicKey *);
typedef int (*fn_InternalPublicKeyOperation_RSA)(void *, unsigned int, unsigned char *,
    unsigned int, unsigned char *, unsigned int *);
typedef int (*fn_InternalPrivateKeyOperation_RSA)(void *, unsigned int, unsigned char *,
    unsigned int, unsigned char *, unsigned int *);
typedef int (*fn_ExternalPublicKeyOperation_RSA)(void *, RSArefPublicKey *, unsigned char *,
    unsigned int, unsigned char *, unsigned int *);
typedef int (*fn_ExternalPrivateKeyOperation_RSA)(void *, RSArefPrivateKey *, unsigned char *,
    unsigned int, unsigned char *, unsigned int *);
typedef int (*fn_GenerateAgreementDataWithECC)(void *, unsigned int, unsigned int,
    unsigned char *, unsigned int, ECCrefPublicKey *, ECCrefPublicKey *, void **);
typedef int (*fn_GenerateKeyWithECC)(void *, unsigned char *, unsigned int,
    ECCrefPublicKey *, ECCrefPublicKey *, void *, void **);
typedef int (*fn_GenerateAgreementDataAndKeyWithECC)(void *, unsigned int, unsigned int,
    unsigned char *, unsigned int, unsigned char *, unsigned int,
    ECCrefPublicKey *, ECCrefPublicKey *, ECCrefPublicKey *, ECCrefPublicKey *, void **);
typedef int (*fn_DestroyKey)(void *, void *);

/* Internal function pointer table */
static struct {
    fn_OpenDevice                       openDevice;
    fn_CloseDevice                      closeDevice;
    fn_OpenSession                      openSession;
    fn_CloseSession                     closeSession;
    fn_GenerateRandom                   generateRandom;
    fn_GenerateKeyPair_ECC              genKeyPairEcc;
    fn_ExportSignPublicKey_ECC          exportSignPubKeyEcc;
    fn_ExportEncPublicKey_ECC           exportEncPubKeyEcc;
    fn_ExternalSign_ECC                 extSignEcc;
    fn_ExternalVerify_ECC               extVerifyEcc;
    fn_InternalSign_ECC                 intSignEcc;
    fn_InternalVerify_ECC               intVerifyEcc;
    fn_ExternalEncrypt_ECC              extEncryptEcc;
    fn_ExternalDecrypt_ECC              extDecryptEcc;
    fn_InternalEncrypt_ECC              intEncryptEcc;
    fn_InternalDecrypt_ECC              intDecryptEcc;
    fn_GetPrivateKeyAccessRight         getPrivKeyAccess;
    fn_ReleasePrivateKeyAccessRight     releasePrivKeyAccess;
    fn_HashInit                         hashInit;
    fn_HashUpdate                       hashUpdate;
    fn_HashFinal                        hashFinal;
    fn_GenerateKeyPair_RSA              genKeyPairRsa;
    fn_ExportSignPublicKey_RSA          exportSignPubKeyRsa;
    fn_ExportEncPublicKey_RSA           exportEncPubKeyRsa;
    fn_InternalPublicKeyOperation_RSA   intPubKeyOpRsa;
    fn_InternalPrivateKeyOperation_RSA  intPrivKeyOpRsa;
    fn_ExternalPublicKeyOperation_RSA   extPubKeyOpRsa;
    fn_ExternalPrivateKeyOperation_RSA  extPrivKeyOpRsa;
    fn_GenerateAgreementDataWithECC     genAgreementDataEcc;
    fn_GenerateKeyWithECC               genKeyWithEcc;
    fn_GenerateAgreementDataAndKeyWithECC genAgreementDataAndKeyEcc;
    fn_DestroyKey                       destroyKey;
} g_sdfFunc = {0};

static void *g_sdfLibHandle = NULL;

#define LOAD_SYM(field, sdfName) do { \
    g_sdfFunc.field = (typeof(g_sdfFunc.field))dlsym(g_sdfLibHandle, #sdfName); \
    if (g_sdfFunc.field == NULL) { \
        BSL_ERR_PUSH_ERROR(SDFP_ERR_DLSYM_FAILED); \
        SDF_DL_Unload(); \
        return SDFP_ERR_DLSYM_FAILED; \
    } \
} while (0)

int32_t SDF_DL_Load(const char *libPath)
{
    if (libPath == NULL) {
        BSL_ERR_PUSH_ERROR(SDFP_ERR_NULL_INPUT);
        return SDFP_ERR_NULL_INPUT;
    }

    if (g_sdfLibHandle != NULL) {
        return SDFP_SUCCESS;
    }

    g_sdfLibHandle = dlopen(libPath, RTLD_NOW | RTLD_LOCAL);
    if (g_sdfLibHandle == NULL) {
        BSL_ERR_PUSH_ERROR(SDFP_ERR_LOAD_FAILED);
        return SDFP_ERR_LOAD_FAILED;
    }

    LOAD_SYM(openDevice,              SDF_OpenDevice);
    LOAD_SYM(closeDevice,             SDF_CloseDevice);
    LOAD_SYM(openSession,             SDF_OpenSession);
    LOAD_SYM(closeSession,            SDF_CloseSession);
    LOAD_SYM(generateRandom,          SDF_GenerateRandom);

    LOAD_SYM(genKeyPairEcc,           SDF_GenerateKeyPair_ECC);
    LOAD_SYM(exportSignPubKeyEcc,     SDF_ExportSignPublicKey_ECC);
    LOAD_SYM(exportEncPubKeyEcc,      SDF_ExportEncPublicKey_ECC);
    LOAD_SYM(extSignEcc,              SDF_ExternalSign_ECC);
    LOAD_SYM(extVerifyEcc,            SDF_ExternalVerify_ECC);
    LOAD_SYM(intSignEcc,              SDF_InternalSign_ECC);
    LOAD_SYM(intVerifyEcc,            SDF_InternalVerify_ECC);
    LOAD_SYM(extEncryptEcc,           SDF_ExternalEncrypt_ECC);
    LOAD_SYM(extDecryptEcc,           SDF_ExternalDecrypt_ECC);
    LOAD_SYM(intEncryptEcc,           SDF_InternalEncrypt_ECC);
    LOAD_SYM(intDecryptEcc,           SDF_InternalDecrypt_ECC);

    LOAD_SYM(getPrivKeyAccess,        SDF_GetPrivateKeyAccessRight);
    LOAD_SYM(releasePrivKeyAccess,    SDF_ReleasePrivateKeyAccessRight);

    LOAD_SYM(hashInit,                SDF_HashInit);
    LOAD_SYM(hashUpdate,              SDF_HashUpdate);
    LOAD_SYM(hashFinal,               SDF_HashFinal);

    LOAD_SYM(genKeyPairRsa,           SDF_GenerateKeyPair_RSA);
    LOAD_SYM(exportSignPubKeyRsa,     SDF_ExportSignPublicKey_RSA);
    LOAD_SYM(exportEncPubKeyRsa,      SDF_ExportEncPublicKey_RSA);
    LOAD_SYM(intPubKeyOpRsa,          SDF_InternalPublicKeyOperation_RSA);
    LOAD_SYM(intPrivKeyOpRsa,         SDF_InternalPrivateKeyOperation_RSA);
    LOAD_SYM(extPubKeyOpRsa,          SDF_ExternalPublicKeyOperation_RSA);
    LOAD_SYM(extPrivKeyOpRsa,         SDF_ExternalPrivateKeyOperation_RSA);

    LOAD_SYM(genAgreementDataEcc,     SDF_GenerateAgreementDataWithECC);
    LOAD_SYM(genKeyWithEcc,           SDF_GenerateKeyWithECC);
    LOAD_SYM(genAgreementDataAndKeyEcc, SDF_GenerateAgreementDataAndKeyWithECC);
    LOAD_SYM(destroyKey,              SDF_DestroyKey);

    return SDFP_SUCCESS;
}

void SDF_DL_Unload(void)
{
    if (g_sdfLibHandle != NULL) {
        dlclose(g_sdfLibHandle);
        g_sdfLibHandle = NULL;
    }
    (void)memset(&g_sdfFunc, 0, sizeof(g_sdfFunc));
}

/* ======== Wrapper functions ======== */

#define SDF_DL_ERR_NOT_LOADED  SDFP_ERR_NOT_LOADED

int SDF_DL_OpenDevice(void **phDeviceHandle)
{
    if (g_sdfFunc.openDevice == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.openDevice(phDeviceHandle);
}

int SDF_DL_CloseDevice(void *hDeviceHandle)
{
    if (g_sdfFunc.closeDevice == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.closeDevice(hDeviceHandle);
}

int SDF_DL_OpenSession(void *hDeviceHandle, void **phSessionHandle)
{
    if (g_sdfFunc.openSession == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.openSession(hDeviceHandle, phSessionHandle);
}

int SDF_DL_CloseSession(void *hSessionHandle)
{
    if (g_sdfFunc.closeSession == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.closeSession(hSessionHandle);
}

int SDF_DL_GenerateRandom(void *hSessionHandle, unsigned int uiLength, unsigned char *pucRandom)
{
    if (g_sdfFunc.generateRandom == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.generateRandom(hSessionHandle, uiLength, pucRandom);
}

int SDF_DL_GenerateKeyPair_ECC(void *hSessionHandle, unsigned int uiAlgID,
    unsigned int uiKeyLength, ECCrefPublicKey *pucPublicKey, ECCrefPrivateKey *pucPrivateKey)
{
    if (g_sdfFunc.genKeyPairEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.genKeyPairEcc(hSessionHandle, uiAlgID, uiKeyLength, pucPublicKey, pucPrivateKey);
}

int SDF_DL_ExportSignPublicKey_ECC(void *hSessionHandle, unsigned int uiKeyIndex,
    ECCrefPublicKey *pucPublicKey)
{
    if (g_sdfFunc.exportSignPubKeyEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.exportSignPubKeyEcc(hSessionHandle, uiKeyIndex, pucPublicKey);
}

int SDF_DL_ExportEncPublicKey_ECC(void *hSessionHandle, unsigned int uiKeyIndex,
    ECCrefPublicKey *pucPublicKey)
{
    if (g_sdfFunc.exportEncPubKeyEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.exportEncPubKeyEcc(hSessionHandle, uiKeyIndex, pucPublicKey);
}

int SDF_DL_ExternalSign_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCSignature *pucSignature)
{
    if (g_sdfFunc.extSignEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extSignEcc(hSessionHandle, uiAlgID, pucPrivateKey, pucData, uiDataLength,
        pucSignature);
}

int SDF_DL_ExternalVerify_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCSignature *pucSignature)
{
    if (g_sdfFunc.extVerifyEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extVerifyEcc(hSessionHandle, uiAlgID, pucPublicKey, pucData, uiDataLength,
        pucSignature);
}

int SDF_DL_InternalSign_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCSignature *pucSignature)
{
    if (g_sdfFunc.intSignEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intSignEcc(hSessionHandle, uiISKIndex, pucData, uiDataLength, pucSignature);
}

int SDF_DL_InternalVerify_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCSignature *pucSignature)
{
    if (g_sdfFunc.intVerifyEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intVerifyEcc(hSessionHandle, uiISKIndex, pucData, uiDataLength, pucSignature);
}

int SDF_DL_ExternalEncrypt_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCCipher *pucEncData)
{
    if (g_sdfFunc.extEncryptEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extEncryptEcc(hSessionHandle, uiAlgID, pucPublicKey, pucData, uiDataLength,
        pucEncData);
}

int SDF_DL_ExternalDecrypt_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, ECCCipher *pucEncData, unsigned char *pucData,
    unsigned int *puiDataLength)
{
    if (g_sdfFunc.extDecryptEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extDecryptEcc(hSessionHandle, uiAlgID, pucPrivateKey, pucEncData, pucData,
        puiDataLength);
}

int SDF_DL_InternalEncrypt_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCCipher *pucEncData)
{
    if (g_sdfFunc.intEncryptEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intEncryptEcc(hSessionHandle, uiISKIndex, pucData, uiDataLength, pucEncData);
}

int SDF_DL_InternalDecrypt_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    ECCCipher *pucEncData, unsigned char *pucData, unsigned int *puiDataLength)
{
    if (g_sdfFunc.intDecryptEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intDecryptEcc(hSessionHandle, uiISKIndex, pucEncData, pucData, puiDataLength);
}

int SDF_DL_GetPrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucPassword, unsigned int uiPwdLength)
{
    if (g_sdfFunc.getPrivKeyAccess == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.getPrivKeyAccess(hSessionHandle, uiKeyIndex, pucPassword, uiPwdLength);
}

int SDF_DL_ReleasePrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex)
{
    if (g_sdfFunc.releasePrivKeyAccess == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.releasePrivKeyAccess(hSessionHandle, uiKeyIndex);
}

int SDF_DL_HashInit(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucID, unsigned int uiIDLength)
{
    if (g_sdfFunc.hashInit == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.hashInit(hSessionHandle, uiAlgID, pucPublicKey, pucID, uiIDLength);
}

int SDF_DL_HashUpdate(void *hSessionHandle, unsigned char *pucData, unsigned int uiDataLength)
{
    if (g_sdfFunc.hashUpdate == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.hashUpdate(hSessionHandle, pucData, uiDataLength);
}

int SDF_DL_HashFinal(void *hSessionHandle, unsigned char *pucHash, unsigned int *puiHashLength)
{
    if (g_sdfFunc.hashFinal == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.hashFinal(hSessionHandle, pucHash, puiHashLength);
}

int SDF_DL_GenerateKeyPair_RSA(void *hSessionHandle, unsigned int uiKeyBits,
    RSArefPublicKey *pucPublicKey, RSArefPrivateKey *pucPrivateKey)
{
    if (g_sdfFunc.genKeyPairRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.genKeyPairRsa(hSessionHandle, uiKeyBits, pucPublicKey, pucPrivateKey);
}

int SDF_DL_ExportSignPublicKey_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    RSArefPublicKey *pucPublicKey)
{
    if (g_sdfFunc.exportSignPubKeyRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.exportSignPubKeyRsa(hSessionHandle, uiKeyIndex, pucPublicKey);
}

int SDF_DL_ExportEncPublicKey_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    RSArefPublicKey *pucPublicKey)
{
    if (g_sdfFunc.exportEncPubKeyRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.exportEncPubKeyRsa(hSessionHandle, uiKeyIndex, pucPublicKey);
}

int SDF_DL_InternalPublicKeyOperation_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucDataInput, unsigned int uiInputLength, unsigned char *pucDataOutput,
    unsigned int *puiOutputLength)
{
    if (g_sdfFunc.intPubKeyOpRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intPubKeyOpRsa(hSessionHandle, uiKeyIndex, pucDataInput, uiInputLength,
        pucDataOutput, puiOutputLength);
}

int SDF_DL_InternalPrivateKeyOperation_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucDataInput, unsigned int uiInputLength, unsigned char *pucDataOutput,
    unsigned int *puiOutputLength)
{
    if (g_sdfFunc.intPrivKeyOpRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.intPrivKeyOpRsa(hSessionHandle, uiKeyIndex, pucDataInput, uiInputLength,
        pucDataOutput, puiOutputLength);
}

int SDF_DL_ExternalPublicKeyOperation_RSA(void *hSessionHandle,
    RSArefPublicKey *pucPublicKey, unsigned char *pucDataInput, unsigned int uiInputLength,
    unsigned char *pucDataOutput, unsigned int *puiOutputLength)
{
    if (g_sdfFunc.extPubKeyOpRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extPubKeyOpRsa(hSessionHandle, pucPublicKey, pucDataInput, uiInputLength,
        pucDataOutput, puiOutputLength);
}

int SDF_DL_ExternalPrivateKeyOperation_RSA(void *hSessionHandle,
    RSArefPrivateKey *pucPrivateKey, unsigned char *pucDataInput, unsigned int uiInputLength,
    unsigned char *pucDataOutput, unsigned int *puiOutputLength)
{
    if (g_sdfFunc.extPrivKeyOpRsa == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.extPrivKeyOpRsa(hSessionHandle, pucPrivateKey, pucDataInput, uiInputLength,
        pucDataOutput, puiOutputLength);
}

int SDF_DL_GenerateAgreementDataWithECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned int uiKeyBits, unsigned char *pucSponsorID, unsigned int uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey, ECCrefPublicKey *pucSponsorTmpPublicKey,
    void **phAgreementHandle)
{
    if (g_sdfFunc.genAgreementDataEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.genAgreementDataEcc(hSessionHandle, uiISKIndex, uiKeyBits,
        pucSponsorID, uiSponsorIDLength, pucSponsorPublicKey, pucSponsorTmpPublicKey,
        phAgreementHandle);
}

int SDF_DL_GenerateKeyWithECC(void *hSessionHandle, unsigned char *pucResponseID,
    unsigned int uiResponseIDLength, ECCrefPublicKey *pucResponsePublicKey,
    ECCrefPublicKey *pucResponseTmpPublicKey, void *hAgreementHandle, void **phKeyHandle)
{
    if (g_sdfFunc.genKeyWithEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.genKeyWithEcc(hSessionHandle, pucResponseID, uiResponseIDLength,
        pucResponsePublicKey, pucResponseTmpPublicKey, hAgreementHandle, phKeyHandle);
}

int SDF_DL_GenerateAgreementDataAndKeyWithECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned int uiKeyBits, unsigned char *pucResponseID, unsigned int uiResponseIDLength,
    unsigned char *pucSponsorID, unsigned int uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey, ECCrefPublicKey *pucSponsorTmpPublicKey,
    ECCrefPublicKey *pucResponsePublicKey, ECCrefPublicKey *pucResponseTmpPublicKey,
    void **phKeyHandle)
{
    if (g_sdfFunc.genAgreementDataAndKeyEcc == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.genAgreementDataAndKeyEcc(hSessionHandle, uiISKIndex, uiKeyBits,
        pucResponseID, uiResponseIDLength, pucSponsorID, uiSponsorIDLength,
        pucSponsorPublicKey, pucSponsorTmpPublicKey, pucResponsePublicKey,
        pucResponseTmpPublicKey, phKeyHandle);
}

int SDF_DL_DestroyKey(void *hSessionHandle, void *hKeyHandle)
{
    if (g_sdfFunc.destroyKey == NULL) { return SDF_DL_ERR_NOT_LOADED; }
    return g_sdfFunc.destroyKey(hSessionHandle, hKeyHandle);
}
