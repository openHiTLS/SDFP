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

#include <string.h>

#include "bsl_sal.h"
#include "crypt_types.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"

#include "bsl_bytes.h"
#include "crypt_utils.h"
#include "rsa_local.h"
#include "sdfp_errno.h"
#include "provider.h"

static void MaskDB(uint8_t *maskedDB, uint32_t len, const uint8_t *salt, uint32_t saltLen, uint32_t msBit)
{
    uint8_t *tmp = maskedDB + (len - saltLen) - 1; // init point to pos of 0x01
    *tmp ^= 0x01;
    tmp++;
    uint32_t i;
    for (i = 0; i < saltLen; i++) {
        tmp[i] ^= salt[i];
    }
    if (msBit != 0) {
        // Set the leftmost 8emLen - emBits bits of the leftmost octet in maskedDB to zero
        maskedDB[0] &= ((uint8_t)(0xFF >> (8 - msBit)));
    }
}

static int32_t PssEncodeLengthCheck(uint32_t modBits, uint32_t hLen,
    uint32_t saltLen, uint32_t dataLen, uint32_t padLen)
{ 
    if (modBits < RSA_MIN_MODULUS_BITS || modBits > RSA_MAX_MODULUS_BITS) {
        return CRYPT_RSA_ERR_KEY_BITS;
    }
    if (hLen > RSA_MAX_MODULUS_LEN || dataLen != hLen) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    uint32_t keyBytes = BN_BITS_TO_BYTES(modBits);
    if (keyBytes != padLen) { // The length required for padding does not match the key module length (API convention).
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }   
    if (saltLen == (uint32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN) {
        return CRYPT_SUCCESS;
    }
    if (saltLen > RSA_MAX_MODULUS_LEN) {
        return CRYPT_RSA_ERR_PSS_SALT_LEN;
    }
    uint32_t emLen = keyBytes;
    // the octet length of EM will be one less than k if modBits - 1 is divisible by 8 and equal to k otherwise
    if (((modBits - 1) & 0x7) == 0) {
        emLen--;
    }
    if (emLen < hLen + saltLen + 2) { // RFC: If emLen < hLen + sLen + 2, output "encoding error" and stop.
        return CRYPT_RSA_ERR_PSS_SALT_LEN;
    }
    return CRYPT_SUCCESS;
}

static int32_t GenPssSalt(SDFP_RSA_Ctx *ctx, CRYPT_Data *salt, CRYPT_MD_AlgId mdId, int32_t saltLen, uint32_t padBuffLen)
{
    uint32_t hashLen = CRYPT_EAL_MdGetDigestSize(mdId);
    if (saltLen == CRYPT_RSA_SALTLEN_TYPE_HASHLEN) { // saltLen is -1
        salt->len = hashLen;
    } else if (saltLen == CRYPT_RSA_SALTLEN_TYPE_MAXLEN ||
        saltLen == CRYPT_RSA_SALTLEN_TYPE_AUTOLEN) { // saltLen is -2 or -3
        salt->len = padBuffLen - hashLen - 2; // salt, obtains from the DRBG
    } else {
        salt->len = (uint32_t)saltLen;
    }

    salt->data = BSL_SAL_Malloc(salt->len);
    if (salt->data == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    // Obtain the salt through the public random number.
    int32_t ret = SDF_DL_GenerateRandom(ctx->hSessionHandle, salt->len, salt->data);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        BSL_SAL_FREE(salt->data);
        ret = SDFP_ERR_GEN_RANDOM;
    }
    return ret;
}

int32_t CRYPT_RSA_SetPss_ex(SDFP_RSA_Ctx *ctx, CRYPT_MD_AlgId mdId, CRYPT_MD_AlgId mgfId,
    uint32_t saltLen, const uint8_t *data, uint32_t dataLen, uint8_t *pad, uint32_t padLen)
{
    int32_t ret;
    if (ctx == NULL || mdId == 0 || mgfId == 0 || pad == NULL || data == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_Data salt = {0};
    bool kat = false; // mark
    if (ctx->pad.salt.data != NULL) {
        kat = true;
        salt.data = ctx->pad.salt.data;
        salt.len = ctx->pad.salt.len;
        ctx->pad.salt.data = NULL;
        ctx->pad.salt.len = 0;
    } else if (saltLen != 0) {
        // Generate a salt information to the salt.
        ret = GenPssSalt(ctx, &salt, mdId, (int32_t)saltLen, padLen);
        RETURN_RET_IF((ret != CRYPT_SUCCESS), CRYPT_RSA_ERR_GEN_SALT);
    }
    RETURN_RET_IF((salt.data == NULL && salt.len != 0), CRYPT_RSA_ERR_PSS_SALT_DATA);
    uint32_t keyBits = CRYPT_RSA_GetBits_ex(ctx);
    uint32_t hLen = CRYPT_EAL_MdGetDigestSize(mdId);
    ret = PssEncodeLengthCheck(keyBits, hLen, salt.len, dataLen, padLen);
    if (ret != CRYPT_SUCCESS) {
        if ((kat != true) && (saltLen != 0)) {
            BSL_SAL_ClearFree(salt.data, salt.len);
        }
        return ret;
    }
    uint8_t *em = pad;
    uint32_t emLen = BN_BITS_TO_BYTES(keyBits);
    // the octet length of EM will be one less than k if modBits - 1 is divisible by 8 and equal to k otherwise
    uint32_t msBit = ((keyBits - 1) & 0x7);
    if (msBit == 0) {
        emLen--;
        *em = 0;
        em++;
    }
    em[emLen - 1] = 0xbc; // EM = maskedDB || H || 0xbc.

    // set H
    static const uint8_t zeros8[8] = {0};
    const CRYPT_ConstData hashData[] = {{zeros8, sizeof(zeros8)}, {data, dataLen}, {salt.data, salt.len}};
    const uint32_t maskedDBLen = emLen - hLen - 1;
    uint8_t *h = em + maskedDBLen;
    GOTO_ERR_IF_EX(CRYPT_CalcHash_ex(mdId, hashData, sizeof(hashData) / sizeof(hashData[0]), h, &hLen), ret);
    // set maskedDB
    GOTO_ERR_IF_EX(CRYPT_Mgf1_ex(mgfId, h, hLen, em, maskedDBLen), ret);
    MaskDB(em, maskedDBLen, salt.data, salt.len, msBit);
ERR:
    if ((kat != true) && (saltLen != 0)) {
        BSL_SAL_ClearFree(salt.data, salt.len);
    }
    return ret;
}

static int32_t GetVerifySaltLen(const uint8_t *emData, const uint8_t *dbBuff, uint32_t maskedDBLen, uint32_t msBit,
    uint32_t *saltLen)
{   
    uint32_t i = 0;
    uint8_t *tmpBuff = (uint8_t *)BSL_SAL_Malloc(maskedDBLen);
    if (tmpBuff == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    (void)memcpy(tmpBuff, dbBuff, maskedDBLen);
    if (msBit != 0) { 
        tmpBuff[0] &= ((uint8_t)(0xFF >> (8 - msBit)));  // Set the leftmost 8emLen - emBits bits to zero
    }
    
    for (i = 0; i < maskedDBLen; i++) {
        tmpBuff[i] ^= emData[i];
        if (tmpBuff[i] != 0) {
            break;
        }
    }
    if (i == maskedDBLen || tmpBuff[i] != 0x01) {
        BSL_SAL_FREE(tmpBuff);
        return CRYPT_RSA_ERR_PSS_SALT_LEN;
    }
    i++;
    BSL_SAL_FREE(tmpBuff); 
    *saltLen = maskedDBLen - i;
    return CRYPT_SUCCESS;
}

static int32_t GetAndVerifyDB(CRYPT_MD_AlgId mgfId, const CRYPT_Data *emData,
    const CRYPT_Data *dbBuff, uint32_t *saltLen, uint32_t msBit)
{   
    uint32_t maskedDBLen = dbBuff->len;
    uint32_t hLen = emData->len - maskedDBLen - 1;
    uint32_t tmpSaltLen = *saltLen; 
    const uint8_t *h = emData->data + maskedDBLen;
    int32_t ret = CRYPT_Mgf1_ex(mgfId, h, hLen, dbBuff->data, dbBuff->len);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (tmpSaltLen == (uint32_t)CRYPT_RSA_SALTLEN_TYPE_AUTOLEN) {
        ret = GetVerifySaltLen(emData->data, dbBuff->data, maskedDBLen, msBit, &tmpSaltLen);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }
    // A ^ B == C => A ^ C == B
    MaskDB(dbBuff->data, dbBuff->len, h - tmpSaltLen, tmpSaltLen, msBit);
    if (memcmp(dbBuff->data, emData->data, maskedDBLen - tmpSaltLen) != 0) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }
    *saltLen = tmpSaltLen;
    return CRYPT_SUCCESS;
}

static int32_t VerifyH(CRYPT_MD_AlgId mdId, const CRYPT_Data *mHash, const CRYPT_Data *salt,
    const CRYPT_Data *h, const CRYPT_Data *hBuff)
{   
    static const uint8_t zeros8[8] = {0};
    const CRYPT_ConstData hashData[] = {
        {zeros8, sizeof(zeros8)},
        {mHash->data, mHash->len},
        {salt->data, salt->len}
    };
    
    uint32_t hLen = hBuff->len;
    int32_t ret = CRYPT_CalcHash_ex(mdId, hashData, sizeof(hashData) / sizeof(hashData[0]), hBuff->data, &hLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (memcmp(h->data, hBuff->data, hLen) != 0) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }
    return CRYPT_SUCCESS;
}

// Reverse verification process of EMSA-PSS Encoding Operation:
// MGF(H,maskedDBLen) ^ MaskedDB => DB' (PS||0x01||salt'),  H' = Hash(padding1 || mHash || salt') == H ?
int32_t CRYPT_RSA_VerifyPss_ex(SDFP_RSA_Ctx *ctx, CRYPT_MD_AlgId mdId, CRYPT_MD_AlgId mgfId,
    uint32_t saltLen, const uint8_t *data, uint32_t dataLen, const uint8_t *pad, uint32_t padLen)
{
    if (ctx == NULL || mdId == 0 || mgfId == 0 || pad == NULL || data == NULL) {
        return CRYPT_NULL_INPUT;
    }
    int32_t ret;
    uint32_t keyBits = CRYPT_RSA_GetBits_ex(ctx);
    uint32_t hLen = CRYPT_EAL_MdGetDigestSize(mdId);
    uint32_t saltLength = saltLen;
    if (saltLength == (uint32_t)CRYPT_RSA_SALTLEN_TYPE_HASHLEN) { // saltLength is -1
        saltLength = (uint32_t)CRYPT_EAL_MdGetDigestSize(mdId);
    } else if (saltLength == (uint32_t)CRYPT_RSA_SALTLEN_TYPE_MAXLEN) { // saltLength is -2
        saltLength = (uint32_t)(padLen - CRYPT_EAL_MdGetDigestSize(mdId) - 2); // salt, obtains DRBG
    }
    RETURN_RET_IF_ERR(PssEncodeLengthCheck(keyBits, hLen, saltLength, dataLen, padLen), ret);
    //  EM = maskedDB || H || 0xbc
    RETURN_RET_IF((pad[padLen - 1] != 0xbc), CRYPT_RSA_NOR_VERIFY_FAIL);

    const uint8_t *em = pad;
    uint32_t emLen = BN_BITS_TO_BYTES(keyBits);
    // the octet length of EM will be one less than k if modBits - 1 is divisible by 8 and equal to k otherwise
    uint32_t msBit = ((keyBits - 1) & 0x7);
    if (msBit == 0) {
        emLen--;
        em++;
    }
    // if msBit == 0, 8emLen == emBits, pad[0] should be 0
    // the leftmost 8emLen - emBits bits of the leftmost octet in maskedDB should be 0
    RETURN_RET_IF(((pad[0] >> msBit) != 0), CRYPT_RSA_NOR_VERIFY_FAIL);
    uint8_t *tmpBuff = BSL_SAL_Malloc(emLen); // for maskDB' / DB' and H'
    RETURN_RET_IF((tmpBuff == NULL), CRYPT_MEM_ALLOC_FAIL);

    const uint32_t maskedDBLen = emLen - hLen - 1;
    const CRYPT_Data dbBuff = {tmpBuff, maskedDBLen};
    const CRYPT_Data emData = {(uint8_t *)(uintptr_t)em, emLen};
    const CRYPT_Data mHash = {(uint8_t *)(uintptr_t)data, dataLen};
    const CRYPT_Data h     = {(uint8_t *)(uintptr_t)&em[maskedDBLen], hLen};
    const CRYPT_Data hBuff = {&tmpBuff[maskedDBLen], hLen};
    ret = GetAndVerifyDB(mgfId, &emData, &dbBuff, &saltLength, msBit);
    if (ret != CRYPT_SUCCESS) {
        (void)memset(tmpBuff, 0, emLen);
        BSL_SAL_FREE(tmpBuff);
        return ret;
    }
    const CRYPT_Data salt = {&tmpBuff[maskedDBLen - saltLength], saltLength};
    ret = VerifyH(mdId, &mHash, &salt, &h, &hBuff);
    (void)memset(tmpBuff, 0, emLen);
    BSL_SAL_FREE(tmpBuff);
    return ret;
}

static int32_t PkcsSetLengthCheck(uint32_t emLen, uint32_t hashLen, uint32_t algIdentLen)
{
    if (emLen > RSA_MAX_MODULUS_LEN || hashLen > RSA_MAX_MODULUS_LEN) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    if (hashLen == 0) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    /* The length of the pad must exceed 11 bytes at least. tLen = hashLen + algIdentLen */
    if (emLen < hashLen + algIdentLen + 11) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    return CRYPT_SUCCESS;
}

static int32_t PkcsGetIdentifier(CRYPT_MD_AlgId hashId, CRYPT_Data *algIdentifier)
{
    static uint8_t sha1TInfo[] = {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05,
        0x00, 0x04, 0x14};
    static uint8_t sha224TInfo[] = {0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c};
    static uint8_t sha256TInfo[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    static uint8_t sha384TInfo[] = {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
    static uint8_t sha512TInfo[] = {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};
    static uint8_t md5TInfo[] = {0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x02, 0x05, 0x05, 0x00, 0x04, 0x10};
    static uint8_t sm3TInfo[] = {0x30, 0x30, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01,
        0x83, 0x11, 0x05, 0x00, 0x04, 0x20};
    algIdentifier->data = NULL;
    algIdentifier->len = 0;

    if (hashId == CRYPT_MD_SHA1) {
        algIdentifier->data = (uint8_t *)sha1TInfo;
        algIdentifier->len = sizeof(sha1TInfo);
    } else if (hashId == CRYPT_MD_SHA224) {
        algIdentifier->data = (uint8_t *)sha224TInfo;
        algIdentifier->len = sizeof(sha224TInfo);
    } else if (hashId == CRYPT_MD_SHA256) {
        algIdentifier->data = (uint8_t *)sha256TInfo;
        algIdentifier->len = sizeof(sha256TInfo);
    } else if (hashId == CRYPT_MD_SHA384) {
        algIdentifier->data = (uint8_t *)sha384TInfo;
        algIdentifier->len = sizeof(sha384TInfo);
    } else if (hashId == CRYPT_MD_SHA512) {
        algIdentifier->data = (uint8_t *)sha512TInfo;
        algIdentifier->len = sizeof(sha512TInfo);
    } else if (hashId == CRYPT_MD_MD5) {
        algIdentifier->data = (uint8_t *)md5TInfo;
        algIdentifier->len = sizeof(md5TInfo);
    } else if (hashId == CRYPT_MD_SM3) {
        algIdentifier->data = (uint8_t *)sm3TInfo;
        algIdentifier->len = sizeof(sm3TInfo);
    } else {
        return CRYPT_RSA_ERR_MD_ALGID;
    }
    return CRYPT_SUCCESS;
}

// Pad output format:EM = 00 || 01 || PS || 00 || T; where T = algIdentifier || hash(M);
// hash(M) is the input parameter data of this function.
int32_t CRYPT_RSA_SetPkcsV15Type1_ex(CRYPT_MD_AlgId hashId, const uint8_t *data, uint32_t dataLen,
    uint8_t *pad, uint32_t padLen)
{
    int32_t ret;
    uint32_t padSize;
    uint8_t *tmp = pad;
    uint32_t tmpLen = padLen;
    if (pad == NULL || data == NULL) {
        return CRYPT_NULL_INPUT;
    }
    CRYPT_Data algIdentifier = {NULL, 0};
    ret = PkcsGetIdentifier(hashId, &algIdentifier);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = PkcsSetLengthCheck(padLen, dataLen, algIdentifier.len);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    // Considering that the data space and pad space may overlap,
    // move the data to the specified position(the end of the pad).
    memmove(pad + (padLen - dataLen), data, dataLen);
    *tmp = 0x0;
    tmp++;
    *tmp = 0x1;
    tmp++;
    tmpLen -= 2; // Skip the first 2 bytes.

    // PS length: padSize = padLen - dataLen - algIdentifier.len - 3
    padSize = padLen - dataLen - algIdentifier.len - 3;
    memset(tmp, 0xff, padSize); // 0xff padded in PS
    tmp += padSize;
    tmpLen -= padSize;

    *tmp = 0x0;
    tmp++;
    tmpLen--;

    memcpy(tmp, algIdentifier.data, algIdentifier.len);
    return CRYPT_SUCCESS;
}

int32_t CRYPT_RSA_VerifyPkcsV15Type1_ex(CRYPT_MD_AlgId hashId, const uint8_t *pad, uint32_t padLen,
    const uint8_t *data, uint32_t dataLen)
{
    if (pad == NULL || data == NULL) {
        return CRYPT_NULL_INPUT;
    }

    if (padLen == 0 || dataLen == 0) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }

    uint8_t *padBuff = BSL_SAL_Malloc(padLen);
    if (padBuff == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    int32_t ret = CRYPT_RSA_SetPkcsV15Type1_ex(hashId, data, dataLen, padBuff, padLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_FREE(padBuff);
        return ret;
    }

    if (memcmp(pad, padBuff, padLen) != 0) {
        BSL_SAL_FREE(padBuff);
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }
    BSL_SAL_FREE(padBuff);
    return CRYPT_SUCCESS;
}

static int32_t OaepSetLengthCheck(uint32_t outLen, uint32_t inLen, uint32_t hashLen)
{
    if (outLen > RSA_MAX_MODULUS_LEN || inLen > RSA_MAX_MODULUS_LEN || hashLen > HASH_MAX_MDSIZE) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    if (outLen == 0 || hashLen == 0) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    // If mLen > k - 2hLen - 2, output "message too long" and stop.
    if (inLen + 2 * hashLen + 2 > outLen) {
        return CRYPT_RSA_ERR_ENC_BITS;
    }
    return CRYPT_SUCCESS;
}

static int32_t OaepSetPs(const uint8_t *in, uint32_t inLen, uint8_t *db, uint32_t padLen, uint32_t hashLen)
{   
    uint8_t *ps = db + hashLen;
    // Generate a padding string PS consisting of k - mLen - 2hLen - 2 zero octets.  The length of PS may be zero
    // This operation cannot be reversed because the OaepSetLengthCheck has checked the validity of the data.
    uint32_t psLen = padLen - inLen - 2 * hashLen - 2;
    // padding 0x00
    (void)memset(ps, 0, psLen);
    ps += psLen;
    *ps = 0x01;
    ps++;
    /**
     * padLen minus twice hashLen, then subtract 2 bytes of fixed data, and subtract the padding length.
     * The remaining length is the plaintext length.
     */
    if (inLen > padLen - 2 * hashLen - 2 - psLen) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    memcpy(ps, in, inLen);
    return CRYPT_SUCCESS;
}

static int32_t OaepSetMaskedDB(CRYPT_MD_AlgId mgfId, uint8_t *db, uint8_t *seed, uint32_t padLen,
    uint32_t hashLen)
{
    int32_t ret;
    uint32_t i;
    uint32_t maskedDBLen = padLen - hashLen - 1;
    uint8_t *maskedDB = (uint8_t *)BSL_SAL_Malloc(maskedDBLen);
    if (maskedDB == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }

    ret = CRYPT_Mgf1_ex(mgfId, seed, hashLen, maskedDB, maskedDBLen);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    for (i = 0; i < maskedDBLen; i++) {
        db[i] ^= maskedDB[i];
    }
EXIT:
    BSL_SAL_CleanseData(maskedDB, maskedDBLen);
    BSL_SAL_FREE(maskedDB);
    return ret;
}

static int32_t OaepSetSeedMask(CRYPT_MD_AlgId mgfId, uint8_t *db, uint8_t *seed, uint32_t padLen,
    uint32_t hashLen)
{
    uint32_t i;
    int32_t ret;
    uint8_t seedmask[HASH_MAX_MDSIZE];
    uint32_t maskedDBLen = padLen - hashLen - 1;

    ret = CRYPT_Mgf1_ex(mgfId, db, maskedDBLen, seedmask, hashLen);
    if (ret != CRYPT_SUCCESS) {
        goto EXIT;
    }
    for (i = 0; i < hashLen; i++) {
        seed[i] ^= seedmask[i];
    }
EXIT:
    BSL_SAL_CleanseData(seedmask, hashLen);
    return ret;
}

int32_t CRYPT_RSA_SetPkcs1Oaep_ex(SDFP_RSA_Ctx *ctx, const uint8_t *in, uint32_t inLen, uint8_t *pad, uint32_t padLen)
{
    int32_t ret;
    CRYPT_MD_AlgId mdId = ctx->pad.para.oaep.mdId;
    CRYPT_MD_AlgId mgfId = ctx->pad.para.oaep.mgfId;

    if ((in == NULL && inLen != 0) || pad == NULL) {
        return CRYPT_NULL_INPUT;
    }

    uint32_t hashLen = CRYPT_EAL_MdGetDigestSize(mdId);

    /* If mLen > k - 2hLen - 2, output "message too long" and stop<rfc8017>
        k is output len, hLen is hashLen, mLen is inLen
    */
    ret = OaepSetLengthCheck(padLen, inLen, hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    *pad = 0x00;
    uint8_t *seed = pad + 1;
    // Generate a random octet string seed of length hLen<rfc8017>
    ret = SDF_DL_GenerateRandom(ctx->hSessionHandle, hashLen, seed);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_GEN_RANDOM;
    }
    uint8_t *db = seed + hashLen;

    // Calculate hash
    const CRYPT_ConstData data = {ctx->label.data, ctx->label.len};
    ret = CRYPT_CalcHash_ex(mdId, &data, 1, db, &hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    ret = OaepSetPs(in, inLen, db, padLen, hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    // set maskedDB
    ret = OaepSetMaskedDB(mgfId, db, seed, padLen, hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    // set seedmask
    ret = OaepSetSeedMask(mgfId, db, seed, padLen, hashLen);
    return ret;
}

static int32_t OaepVerifyLengthCheck(uint32_t outLen, uint32_t inLen, uint32_t hashLen)
{
    if (outLen > RSA_MAX_MODULUS_LEN || inLen > RSA_MAX_MODULUS_LEN || hashLen > HASH_MAX_MDSIZE) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    if (outLen == 0 || hashLen == 0 || inLen == 0) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    // If k < 2hLen + 2, output "decryption error" and stop
    if (inLen < 2 * hashLen + 2) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }
    return CRYPT_SUCCESS;
}

static int32_t OaepDecodeSeedMask(CRYPT_MD_AlgId mgfId, const uint8_t *in, uint32_t inLen,
    CRYPT_Data *seedMask, uint32_t hashLen)
{   
    uint32_t i;
    int32_t ret;
    
    const uint8_t *maskedSeed = in + 1;
    uint32_t maskedDBLen = inLen - hashLen - 1;
    const uint8_t *maskedDB = maskedSeed + hashLen;
    
    ret = CRYPT_Mgf1_ex(mgfId, maskedDB, maskedDBLen, seedMask->data, hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    for (i = 0; i < hashLen; i++) {
        seedMask->data[i] ^= maskedSeed[i];
    }
    return CRYPT_SUCCESS;
}

static int32_t OaepDecodeMaskedDB(CRYPT_MD_AlgId mgfId, const CRYPT_Data *in, const uint8_t *seedMask,
    uint32_t hashLen, const CRYPT_Data *dbMaskData)
{   
    int32_t ret;
    uint32_t i;
    const uint8_t *maskedDB = in->data + 1 + hashLen;
    uint32_t maskedDBLen = in->len - hashLen - 1;
    
    ret = CRYPT_Mgf1_ex(mgfId, seedMask, hashLen, dbMaskData->data, maskedDBLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    for (i = 0; i < maskedDBLen; i++) {
        dbMaskData->data[i] ^= maskedDB[i];
    }
    
    return ret;
}

static int32_t OaepVerifyHashMaskDB(CRYPT_MD_AlgId mdId, CRYPT_Data *paramData, CRYPT_Data *dbMaskData,
    uint32_t hashLen, uint32_t *offset)
{
    int32_t ret;
    uint8_t hashVal[HASH_MAX_MDSIZE];
    CRYPT_ConstData data = {paramData->data, paramData->len};
    ret = CRYPT_CalcHash_ex(mdId, &data, 1, hashVal, &hashLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (memcmp(dbMaskData->data, hashVal, hashLen) != 0) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }

    *offset = hashLen;
    while ((*offset) < dbMaskData->len && dbMaskData->data[(*offset)] == 0) {
        (*offset)++;
    }
    if ((*offset) >= dbMaskData->len) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }

    if (dbMaskData->data[(*offset)] != 0x01) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }

    (*offset)++;
    return ret;
}

int32_t CRYPT_RSA_VerifyPkcs1Oaep_ex(RSA_PadingPara *pad, const uint8_t *in, uint32_t inLen, const uint8_t *param,
    uint32_t paramLen, uint8_t *msg, uint32_t *msgLen)
{
    if (pad == NULL || in == NULL || msg == NULL) {
        return CRYPT_NULL_INPUT;
    }
    uint32_t hashLen = CRYPT_EAL_MdGetDigestSize(pad->mdId);
    if (inLen <= (hashLen + 1)) {
        return CRYPT_RSA_ERR_INPUT_VALUE;
    }
    uint32_t maskedDBLen = inLen - hashLen - 1;
    int32_t ret;
    uint32_t offset;
    uint8_t seedMask[HASH_MAX_MDSIZE];
    CRYPT_Data seedData = { (uint8_t *)(uintptr_t)seedMask, HASH_MAX_MDSIZE };
    CRYPT_Data paramData = { (uint8_t *)(uintptr_t)param, paramLen };
    CRYPT_Data inData = { (uint8_t *)(uintptr_t)in, inLen };
    uint8_t *maskDB = (uint8_t *)BSL_SAL_Malloc(maskedDBLen);
    if (maskDB == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    CRYPT_Data dbMaskData = { maskDB, maskedDBLen };

    /* If k < 2hLen + 2, output "decryption error" and stop.<rfc8017>
        k is intLen , hLen is hashLen
    */
    GOTO_ERR_IF_EX(OaepVerifyLengthCheck(*msgLen, inLen, hashLen), ret);

    GOTO_ERR_IF_EX(OaepDecodeSeedMask(pad->mgfId, in, inLen, &seedData, hashLen), ret);

    GOTO_ERR_IF_EX(OaepDecodeMaskedDB(pad->mgfId, &inData, seedMask, hashLen, &dbMaskData), ret);

    GOTO_ERR_IF_EX(OaepVerifyHashMaskDB(pad->mdId, &paramData, &dbMaskData, hashLen, &offset), ret);

    if (maskedDBLen - offset > *msgLen) {
        ret = CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
        goto ERR;
    }
    memcpy(msg, maskDB + offset, maskedDBLen - offset);
    *msgLen = maskedDBLen - offset;
ERR:
    BSL_SAL_CleanseData(maskDB, maskedDBLen);
    BSL_SAL_FREE(maskDB);
    return ret;
}

// Pad output format: EM = 00 || 02 || PS || 00 || M; where M indicates message.
int32_t CRYPT_RSA_SetPkcsV15Type2_ex(SDFP_RSA_Ctx *ctx, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t outLen)
{
    // If mLen > k - 11, output "message too long" and stop.<rfc8017>
    if (inLen + 11 > outLen) {
        return CRYPT_RSA_BUFF_LEN_NOT_ENOUGH;
    }

    int32_t ret;
    uint32_t i;
    uint8_t *ps = out + 2;
    uint32_t psLen = outLen - inLen - 3;
    uint8_t *msg = out + psLen + 3;

    *out = 0x00;
    *(out + 1) = 0x02;
    *(out + outLen - inLen - 2) = 0x00;
    // msg padding, outLen minus the 3-byte constant, ps length, and start padding.
    memcpy(msg, in, inLen);

    // cal ps
    ret = SDF_DL_GenerateRandom(ctx->hSessionHandle, psLen, ps);
    if (ret != SDR_OK) {
        SDFP_LOG(ret);
        return SDFP_ERR_GEN_RANDOM;
    }
    ps[psLen] = 0;
    for (i = 0; i < psLen; i++) {
        if (*(ps + i) != 0) {
            continue;
        }
        do {
            // no zero
            ret = SDF_DL_GenerateRandom(ctx->hSessionHandle, 1, ps + i);
            if (ret != SDR_OK) {
                SDFP_LOG(ret);
                return SDFP_ERR_GEN_RANDOM;
            }
        } while (*(ps + i) == 0);
    }

    return CRYPT_SUCCESS;
}

int32_t CRYPT_RSA_VerifyPkcsV15Type2_ex(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t *outLen)
{
    uint32_t zeroIndex = 0;
    uint32_t index = ~(0);
    uint32_t firstZero = Uint32ConstTimeEqual(in[0], 0x00);
    uint32_t firstTwo = Uint32ConstTimeEqual(in[1], 0x02);
    // Check the ps starting from subscript 2.
    for (uint32_t i = 2; i < inLen; i++) {
        uint32_t equals0 = Uint32ConstTimeIsZero(in[i]);
        zeroIndex = Uint32ConstTimeSelect(index & equals0, i, zeroIndex);
        index = Uint32ConstTimeSelect(equals0, 0, index);
    }

    uint32_t valid = firstZero & firstTwo & (~index);
    // Pad output format: EM = 00 || 02 || PS || 00 || M; where M is a message, and PS must be >= 8.
    // Therefore, the subscript of the second 0 must be greater than or equal to 10.
    valid &= Uint32ConstTimeGe(zeroIndex, 10);

    zeroIndex++;
    if (valid == 0) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }

    if (inLen - zeroIndex > *outLen) {
        return CRYPT_RSA_NOR_VERIFY_FAIL;
    }

    memcpy(out, in + zeroIndex, inLen - zeroIndex);
    *outLen = inLen - zeroIndex;

    return CRYPT_SUCCESS;
}

int32_t CRYPT_RSA_VerifyPkcsV15Type2TLS_ex(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t *outLen)
{
    uint32_t masterSecretLen = *outLen;
    uint32_t zeroIndex = 0;
    uint32_t index = ~(0);
    uint32_t fist = Uint32ConstTimeEqual(in[0], 0x00);
    uint32_t second = Uint32ConstTimeEqual(in[1], 0x02);
    for (uint32_t i = 2; i < inLen; i++) {
        uint32_t equals0 = Uint32ConstTimeIsZero(in[i]);
        zeroIndex = Uint32ConstTimeSelect(index & equals0, i, zeroIndex);
        index = Uint32ConstTimeSelect(equals0, 0, index);
    }

    uint32_t valid = fist & second & (~index);
    // Pad output format: EM = 00 || 02 || PS || 00 || M; where M is a message, and PS must be >= 8.
    // Therefore, the subscript of the second 0 must be greater than or equal to 10.
    valid &= Uint32ConstTimeGe(zeroIndex, 10);
    zeroIndex++;
    uint32_t secretLen = inLen - zeroIndex;
    valid &= ~(Uint32ConstTimeGt(secretLen, *outLen));
    for (uint32_t i = 0; i < masterSecretLen; i++) {
        uint32_t mask = valid & Uint32ConstTimeLt(i, secretLen);
        uint32_t inIndex = mask & zeroIndex;
        out[i] = Uint8ConstTimeSelect(mask, *(in + inIndex + i), 0);
    }
    *outLen = secretLen;

    // if the 'plaintext' is PKCS15 , the valid should be 0xffffffff, else should be 0
    // so return 0 for success, else return 0xffffffff
    return ~valid;
}
