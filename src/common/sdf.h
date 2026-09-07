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

#ifndef SDF_H
#define SDF_H

#include "sdf_types.h"
#include "sdf_err.h"

#ifdef __cplusplus
extern "C" {
#endif

LONG SDF_OpenDevice(HANDLE *phDeviceHandle);
LONG SDF_CloseDevice(HANDLE hDeviceHandle);
LONG SDF_OpenSession(HANDLE hDeviceHandle, HANDLE *phSessionHandle);
LONG SDF_CloseSession(HANDLE hSessionHandle);
LONG SDF_GetDeviceInfo(HANDLE hSessionHandle, DEVICEINFO *pstDeviceInfo);
LONG SDF_GenerateRandom(HANDLE hSessionHandle, ULONG uiLength, BYTE *pucRandom);

LONG SDF_GetPrivateKeyAccessRight(HANDLE hSessionHandle, ULONG uiKeyIndex,
    BYTE *pucPassword, ULONG uiPwdLength);
LONG SDF_ReleasePrivateKeyAccessRight(HANDLE hSessionHandle, ULONG uiKeyIndex);
LONG SDF_GetKEKAccessRight(HANDLE hSessionHandle, ULONG uiKeyIndex,
    BYTE *pucPassword, ULONG uiPwdLength);
LONG SDF_ReleaseKEKAccessRight(HANDLE hSessionHandle, ULONG uiKeyIndex);

LONG SDF_ExportSignPublicKey_RSA(HANDLE hSessionHandle, ULONG uiKeyIndex,
    RSArefPublicKey *pucPublicKey);
LONG SDF_ExportEncPublicKey_RSA(HANDLE hSessionHandle, ULONG uiKeyIndex,
    RSArefPublicKey *pucPublicKey);
LONG SDF_GenerateKeyPair_RSA(HANDLE hSessionHandle, ULONG uiKeyBits,
    RSArefPublicKey *pucPublicKey, RSArefPrivateKey *pucPrivateKey);

LONG SDF_ExportSignPublicKey_ECC(HANDLE hSessionHandle, ULONG uiKeyIndex,
    ECCrefPublicKey *pucPublicKey);
LONG SDF_ExportEncPublicKey_ECC(HANDLE hSessionHandle, ULONG uiKeyIndex,
    ECCrefPublicKey *pucPublicKey);
LONG SDF_GenerateKeyPair_ECC(HANDLE hSessionHandle, ULONG uiAlgID,
    ULONG uiKeyLength, ECCrefPublicKey *pucPublicKey,
    ECCrefPrivateKey *pucPrivateKey);

LONG SDF_GenerateAgreementDataWithECC(HANDLE hSessionHandle, ULONG uiISKIndex,
    ULONG uiKeyBits, BYTE *pucSponsorID, ULONG uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey,
    ECCrefPublicKey *pucSponsorTmpPublicKey, HANDLE *phAgreementHandle);
LONG SDF_GenerateKeyWithECC(HANDLE hSessionHandle, BYTE *pucResponseID,
    ULONG uiResponseIDLength, ECCrefPublicKey *pucResponsePublicKey,
    ECCrefPublicKey *pucResponseTmpPublicKey, HANDLE hAgreementHandle,
    HANDLE *phKeyHandle);
LONG SDF_GenerateAgreementDataAndKeyWithECC(HANDLE hSessionHandle,
    ULONG uiISKIndex, ULONG uiKeyBits, BYTE *pucResponseID,
    ULONG uiResponseIDLength, BYTE *pucSponsorID, ULONG uiSponsorIDLength,
    ECCrefPublicKey *pucSponsorPublicKey,
    ECCrefPublicKey *pucSponsorTmpPublicKey,
    ECCrefPublicKey *pucResponsePublicKey,
    ECCrefPublicKey *pucResponseTmpPublicKey, HANDLE *phKeyHandle);

LONG SDF_ExternalPublicKeyOperation_RSA(HANDLE hSessionHandle,
    RSArefPublicKey *pucPublicKey, BYTE *pucDataInput, ULONG uiInputLength,
    BYTE *pucDataOutput, ULONG *puiOutputLength);
LONG SDF_InternalPublicKeyOperation_RSA(HANDLE hSessionHandle,
    ULONG uiKeyIndex, BYTE *pucDataInput, ULONG uiInputLength,
    BYTE *pucDataOutput, ULONG *puiOutputLength);
LONG SDF_InternalPrivateKeyOperation_RSA(HANDLE hSessionHandle,
    ULONG uiKeyIndex, BYTE *pucDataInput, ULONG uiInputLength,
    BYTE *pucDataOutput, ULONG *puiOutputLength);
LONG SDF_ExternalPrivateKeyOperation_RSA(HANDLE hSessionHandle,
    RSArefPrivateKey *pucPrivateKey, BYTE *pucDataInput, ULONG uiInputLength,
    BYTE *pucDataOutput, ULONG *puiOutputLength);

LONG SDF_ExternalSign_ECC(HANDLE hSessionHandle, ULONG uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, BYTE *pucData, ULONG uiDataLength,
    ECCSignature *pucSignature);
LONG SDF_ExternalVerify_ECC(HANDLE hSessionHandle, ULONG uiAlgID,
    ECCrefPublicKey *pucPublicKey, BYTE *pucData, ULONG uiDataLength,
    ECCSignature *pucSignature);
LONG SDF_InternalSign_ECC(HANDLE hSessionHandle, ULONG uiISKIndex,
    BYTE *pucData, ULONG uiDataLength, ECCSignature *pucSignature);
LONG SDF_InternalVerify_ECC(HANDLE hSessionHandle, ULONG uiISKIndex,
    BYTE *pucData, ULONG uiDataLength, ECCSignature *pucSignature);
LONG SDF_ExternalEncrypt_ECC(HANDLE hSessionHandle, ULONG uiAlgID,
    ECCrefPublicKey *pucPublicKey, BYTE *pucData, ULONG uiDataLength,
    ECCCipher *pucEncData);
LONG SDF_ExternalDecrypt_ECC(HANDLE hSessionHandle, ULONG uiAlgID,
    ECCrefPrivateKey *pucPrivateKey, ECCCipher *pucEncData, BYTE *pucData,
    ULONG *puiDataLength);
LONG SDF_InternalEncrypt_ECC(HANDLE hSessionHandle, ULONG uiISKIndex,
    BYTE *pucData, ULONG uiDataLength, ECCCipher *pucEncData);
LONG SDF_InternalDecrypt_ECC(HANDLE hSessionHandle, ULONG uiISKIndex,
    ULONG uiECCKeyType, ECCCipher *pucEncData, BYTE *pucData,
    ULONG *puiDataLength);

LONG SDF_ImportKey(HANDLE hSessionHandle, BYTE *pucKey, ULONG uiKeyLength,
    HANDLE *phKeyHandle);
LONG SDF_DestroyKey(HANDLE hSessionHandle, HANDLE hKeyHandle);
LONG SDF_GenerateKeyWithKEK(HANDLE hSessionHandle, ULONG uiKeyBits,
    ULONG uiAlgID, ULONG uiKEKIndex, BYTE *pucKey, ULONG *puiKeyLength,
    HANDLE *phKeyHandle);
LONG SDF_ImportKeyWithKEK(HANDLE hSessionHandle, ULONG uiAlgID,
    ULONG uiKEKIndex, BYTE *pucKey, ULONG uiKeyLength, HANDLE *phKeyHandle);

LONG SDF_EncryptInit(HANDLE hSessionHandle, HANDLE hKeyHandle, ULONG uiAlgID,
    BYTE *pucIV, ULONG uiIVLength);
LONG SDF_EncryptUpdate(HANDLE hSessionHandle, BYTE *pucData,
    ULONG uiDataLength, BYTE *pucEncData, ULONG *puiEncDataLength);
LONG SDF_EncryptFinal(HANDLE hSessionHandle, BYTE *pucLastEncData,
    ULONG *puiLastEncDataLength);
LONG SDF_DecryptInit(HANDLE hSessionHandle, HANDLE hKeyHandle, ULONG uiAlgID,
    BYTE *pucIV, ULONG uiIVLength);
LONG SDF_DecryptUpdate(HANDLE hSessionHandle, BYTE *pucEncData,
    ULONG uiEncDataLength, BYTE *pucData, ULONG *puiDataLength);
LONG SDF_DecryptFinal(HANDLE hSessionHandle, BYTE *pucLastData,
    ULONG *puiLastDataLength);

LONG SDF_HashInit(HANDLE hSessionHandle, ULONG uiAlgID,
    ECCrefPublicKey *pucPublicKey, BYTE *pucID, ULONG uiIDLength);
LONG SDF_HashUpdate(HANDLE hSessionHandle, BYTE *pucData, ULONG uiDataLength);
LONG SDF_HashFinal(HANDLE hSessionHandle, BYTE *pucHash, ULONG *puiHashLength);

LONG SDF_AuthEncInit(HANDLE hSessionHandle, HANDLE hKeyHandle, ULONG uiAlgID,
    BYTE *pucStartVar, ULONG uiStartVarLen, BYTE *pucAad, ULONG uiAadLen,
    ULONG uiDataLen);
LONG SDF_AuthEncUpdate(HANDLE hSessionHandle, BYTE *pucData, ULONG uiDataLen,
    BYTE *pucEncData, ULONG *puiEncDataLen);
LONG SDF_AuthEncFinal(HANDLE hSessionHandle, BYTE *pucLastEncData,
    ULONG *puiLastEncDataLen, BYTE *pucAuthData, ULONG *puiAuthDataLen);
LONG SDF_AuthDecInit(HANDLE hSessionHandle, HANDLE hKeyHandle, ULONG uiAlgID,
    BYTE *pucStartVar, ULONG uiStartVarLen, BYTE *pucAad, ULONG uiAadLen,
    BYTE *pucAuthData, ULONG uiAuthDataLen, ULONG uiDataLen);
LONG SDF_AuthDecUpdate(HANDLE hSessionHandle, BYTE *pucEncData,
    ULONG uiEncDataLen, BYTE *pucData, ULONG *puiDataLen);
LONG SDF_AuthDecFinal(HANDLE hSessionHandle, BYTE *pucLastData,
    ULONG *puiLastDataLen);

#ifdef __cplusplus
}
#endif

#endif /* SDF_H */
