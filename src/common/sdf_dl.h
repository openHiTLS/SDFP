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

#ifndef SDF_DL_H
#define SDF_DL_H

#include <sdf_types.h>
#include <sdf_err.h>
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
    unsigned int uiECCKeyType, ECCCipher *pucEncData, unsigned char *pucData,
    unsigned int *puiDataLength);

/* Key access rights */
int SDF_DL_GetPrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucPassword, unsigned int uiPwdLength);
int SDF_DL_ReleasePrivateKeyAccessRight(void *hSessionHandle, unsigned int uiKeyIndex);
int SDF_DL_GetKEKAccessRight(void *hSessionHandle, unsigned int uiKeyIndex,
    unsigned char *pucPassword, unsigned int uiPwdLength);
int SDF_DL_ReleaseKEKAccessRight(void *hSessionHandle, unsigned int uiKeyIndex);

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

/* Symmetric key import and cipher (streaming) */
int SDF_DL_ImportKey(void *hSessionHandle, unsigned char *pucKey, unsigned int uiKeyLength,
    void **phKeyHandle);
int SDF_DL_EncryptInit(void *hSessionHandle, void *hKeyHandle, unsigned int uiAlgID,
    unsigned char *pucIV, unsigned int uiIVLength);
int SDF_DL_EncryptUpdate(void *hSessionHandle, unsigned char *pucData, unsigned int uiDataLength,
    unsigned char *pucEncData, unsigned int *puiEncDataLength);
int SDF_DL_EncryptFinal(void *hSessionHandle, unsigned char *pucLastEncData,
    unsigned int *puiLastEncDataLength);
int SDF_DL_DecryptInit(void *hSessionHandle, void *hKeyHandle, unsigned int uiAlgID,
    unsigned char *pucIV, unsigned int uiIVLength);
int SDF_DL_DecryptUpdate(void *hSessionHandle, unsigned char *pucEncData,
    unsigned int uiEncDataLength, unsigned char *pucData, unsigned int *puiDataLength);
int SDF_DL_DecryptFinal(void *hSessionHandle, unsigned char *pucLastData,
    unsigned int *puiLastDataLength);
int SDF_DL_GenerateKeyWithKEK(void *hSessionHandle, unsigned int uiKeyBits, unsigned int uiAlgID,
    unsigned int uiKEKIndex, unsigned char *pucKey, unsigned int *puiKeyLength, void **phKeyHandle);
int SDF_DL_ImportKeyWithKEK(void *hSessionHandle, unsigned int uiAlgID, unsigned int uiKEKIndex,
    unsigned char *pucKey, unsigned int uiKeyLength, void **phKeyHandle);

/* SM4-GCM: Authenticated Encryption */
int SDF_DL_AuthEncInit(void *hSessionHandle, void *hKeyHandle, unsigned int uiAlgID,
    unsigned char *pucStartVar, unsigned int uiStartVarLen,
    unsigned char *pucAad, unsigned int uiAadLen, unsigned int uiDataLen);
int SDF_DL_AuthEncUpdate(void *hSessionHandle, unsigned char *pucData, unsigned int uiDataLen,
    unsigned char *pucEncData, unsigned int *puiEncDataLen);
int SDF_DL_AuthEncFinal(void *hSessionHandle,
    unsigned char *pucLastEncData, unsigned int *puiLastEncDataLen,
    unsigned char *pucAuthData, unsigned int *puiAuthDataLen);

/* SM4-GCM: Authenticated Decryption */
int SDF_DL_AuthDecInit(void *hSessionHandle, void *hKeyHandle, unsigned int uiAlgID,
    unsigned char *pucStartVar, unsigned int uiStartVarLen,
    unsigned char *pucAad, unsigned int uiAadLen,
    unsigned char *pucAuthData, unsigned int uiAuthDataLen, unsigned int uiDataLen);
int SDF_DL_AuthDecUpdate(void *hSessionHandle, unsigned char *pucEncData, unsigned int uiEncDataLen,
    unsigned char *pucData, unsigned int *puiDataLen);
int SDF_DL_AuthDecFinal(void *hSessionHandle, unsigned char *pucLastData, unsigned int *puiLastDataLen);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // SDF_DL_H
