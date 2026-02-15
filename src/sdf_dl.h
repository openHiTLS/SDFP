#ifndef SDF_DL_H
#define SDF_DL_H

#include "sdf.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * @brief Load SDF library via dlopen and resolve all function symbols.
 * @param libPath Path to the SDF shared library
 * @return 0 on success, non-zero on failure
 */
int32_t SDF_DL_Load(const char *libPath);

/**
 * @brief Unload the SDF library and clear the function pointer table.
 */
void SDF_DL_Unload(void);

/* Wrapper functions for SDF API calls, with null-check on function pointers */

/* Device/Session management */
int SDF_DL_OpenDevice(void **phDeviceHandle);
int SDF_DL_CloseDevice(void *hDeviceHandle);
int SDF_DL_OpenSession(void *hDeviceHandle, void **phSessionHandle);
int SDF_DL_CloseSession(void *hSessionHandle);
int SDF_DL_GenerateRandom(void *hSessionHandle, unsigned int uiLength, unsigned char *pucRandom);

/* ECC key generation and export */
int SDF_DL_GenerateKeyPair_ECC(void *hSessionHandle, unsigned int uiAlgID,
    unsigned int uiKeyLength, ECCrefPublicKey *pucPublicKey, ECCrefPrivateKey *pucPrivateKey);
int SDF_DL_ExportSignPublicKey_ECC(void *hSessionHandle, unsigned int uiKeyIndex,
    ECCrefPublicKey *pucPublicKey);
int SDF_DL_ExportEncPublicKey_ECC(void *hSessionHandle, unsigned int uiKeyIndex,
    ECCrefPublicKey *pucPublicKey);

/* ECC sign/verify */
int SDF_DL_ExternalSign_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCSignature *pucSignature);
int SDF_DL_ExternalVerify_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCSignature *pucSignature);
int SDF_DL_InternalSign_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCSignature *pucSignature);
int SDF_DL_InternalVerify_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCSignature *pucSignature);

/* ECC encrypt/decrypt */
int SDF_DL_ExternalEncrypt_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucData, unsigned int uiDataLength,
    ECCCipher *pucEncData);
int SDF_DL_ExternalDecrypt_ECC(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, ECCCipher *pucEncData, unsigned char *pucData,
    unsigned int *puiDataLength);
int SDF_DL_InternalEncrypt_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned char *pucData, unsigned int uiDataLength, ECCCipher *pucEncData);
int SDF_DL_InternalDecrypt_ECC(void *hSessionHandle, unsigned int uiISKIndex,
    ECCCipher *pucEncData, unsigned char *pucData, unsigned int *puiDataLength);

/* Key access rights */
int SDF_DL_GetPrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucPassword, unsigned int uiPwdLength);
int SDF_DL_ReleasePrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex);

/* Hash */
int SDF_DL_HashInit(void *hSessionHandle, unsigned int uiAlgID,
    ECCrefPublicKey *pucPublicKey, unsigned char *pucID, unsigned int uiIDLength);
int SDF_DL_HashUpdate(void *hSessionHandle, unsigned char *pucData, unsigned int uiDataLength);
int SDF_DL_HashFinal(void *hSessionHandle, unsigned char *pucHash, unsigned int *puiHashLength);

/* RSA key generation and export */
int SDF_DL_GenerateKeyPair_RSA(void *hSessionHandle, unsigned int uiKeyBits,
    RSArefPublicKey *pucPublicKey, RSArefPrivateKey *pucPrivateKey);
int SDF_DL_ExportSignPublicKey_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    RSArefPublicKey *pucPublicKey);
int SDF_DL_ExportEncPublicKey_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    RSArefPublicKey *pucPublicKey);

/* RSA operations */
int SDF_DL_InternalPublicKeyOperation_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucDataInput, unsigned int uiInputLength, unsigned char *pucDataOutput,
    unsigned int *puiOutputLength);
int SDF_DL_InternalPrivateKeyOperation_RSA(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucDataInput, unsigned int uiInputLength, unsigned char *pucDataOutput,
    unsigned int *puiOutputLength);
int SDF_DL_ExternalPublicKeyOperation_RSA(void *hSessionHandle,
    RSArefPublicKey *pucPublicKey, unsigned char *pucDataInput, unsigned int uiInputLength,
    unsigned char *pucDataOutput, unsigned int *puiOutputLength);
int SDF_DL_ExternalPrivateKeyOperation_RSA(void *hSessionHandle,
    RSArefPrivateKey *pucPrivateKey, unsigned char *pucDataInput, unsigned int uiInputLength,
    unsigned char *pucDataOutput, unsigned int *puiOutputLength);

/* ECC key agreement */
int SDF_DL_GenerateAgreementDataWithECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned int uiKeyBits, unsigned char *pucSponsorID, unsigned int uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey, ECCrefPublicKey *pucSponsorTmpPublicKey,
    void **phAgreementHandle);
int SDF_DL_GenerateKeyWithECC(void *hSessionHandle, unsigned char *pucResponseID,
    unsigned int uiResponseIDLength, ECCrefPublicKey *pucResponsePublicKey,
    ECCrefPublicKey *pucResponseTmpPublicKey, void *hAgreementHandle, void **phKeyHandle);
int SDF_DL_GenerateAgreementDataAndKeyWithECC(void *hSessionHandle, unsigned int uiISKIndex,
    unsigned int uiKeyBits, unsigned char *pucResponseID, unsigned int uiResponseIDLength,
    unsigned char *pucSponsorID, unsigned int uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey, ECCrefPublicKey *pucSponsorTmpPublicKey,
    ECCrefPublicKey *pucResponsePublicKey, ECCrefPublicKey *pucResponseTmpPublicKey,
    void **phKeyHandle);

/* Key destruction */
int SDF_DL_DestroyKey(void *hSessionHandle, void *hKeyHandle);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // SDF_DL_H
