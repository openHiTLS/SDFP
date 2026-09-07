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

#include "bsl_list.h"
#include "bsl_asn1.h"
#include "crypt_errno.h"
#include "crypt_utils.h"

/**
 * Common function to encode ASN.1 template and copy result
 */
static int32_t EncodeAsn1Template(BSL_ASN1_Template *templ, BSL_ASN1_Buffer *asnArr, uint32_t asnArrLen,
    uint8_t *encode, uint32_t *encodeLen)
{
    uint8_t *outBuf = NULL;
    uint32_t outLen = 0;

    int32_t ret = BSL_ASN1_EncodeTemplate(templ, asnArr, asnArrLen, &outBuf, &outLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (outLen > *encodeLen) {
        BSL_SAL_Free(outBuf);
        return CRYPT_ENCODE_BUFF_NOT_ENOUGH;
    }
    
    memcpy(encode, outBuf, outLen);
    BSL_SAL_Free(outBuf);
    *encodeLen = outLen;

    return CRYPT_SUCCESS;
}

/**
 * Common function to decode ASN.1 template and check remaining length
 */
static int32_t DecodeAsn1Template(const uint8_t *encode, uint32_t encodeLen, BSL_ASN1_Template *templ,
    BSL_ASN1_Buffer *asnArr, uint32_t asnArrLen)
{
    uint8_t *tmpEnc = (uint8_t *)(uintptr_t)encode;
    uint32_t tmpEncLen = encodeLen;

    int32_t ret = BSL_ASN1_DecodeTemplate(templ, NULL, &tmpEnc, &tmpEncLen, asnArr, asnArrLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (tmpEncLen != 0) {
        return CRYPT_DECODE_ASN1_BUFF_FAILED;
    }

    for (uint32_t i = 0; i < asnArrLen; i++) {
        if (asnArr[i].len == 0) {
            return CRYPT_DECODE_ASN1_BUFF_LEN_ZERO;
        }
    }
    
    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_GetSignEncodeLen_ex(uint32_t rLen, uint32_t sLen, uint32_t *maxLen)
{
    /**
     * https://docs.microsoft.com/en-us/windows/win32/seccertenroll/about-integer
     * If the integer is positive but the high order bit is set to 1,
     * a leading 0x00 is added to the content to indicate that the number is not negative
     */
    if (rLen == 0 || rLen > UINT32_MAX - 1 || sLen == 0 || sLen > UINT32_MAX - 1 || maxLen == NULL) {
        return CRYPT_INVALID_ARG;
    }
    uint32_t rEncodeLen = 0;
    uint32_t sEncodeLen = 0;
    int32_t ret = BSL_ASN1_GetEncodeLen_ex(rLen + 1, &rEncodeLen); // + 1: if high bit is 1, should add a leading 0x00
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = BSL_ASN1_GetEncodeLen_ex(sLen + 1, &sEncodeLen); // + 1: if high bit is 1, should add a leading 0x00
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (rEncodeLen > UINT32_MAX - sEncodeLen) {
        return CRYPT_ENCODE_ERR_SIGN_LEN_OVERFLOW;
    }
    ret = BSL_ASN1_GetEncodeLen_ex(rEncodeLen + sEncodeLen, maxLen);
    return ret;
}

static BSL_ASN1_TemplateItem g_signTempl[] = {
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
        {BSL_ASN1_TAG_INTEGER, 0, 1},
        {BSL_ASN1_TAG_INTEGER, 0, 1},
};

int32_t CRYPT_EAL_EncodeSign_ex(const uint8_t *r, const uint8_t *s, uint8_t *encode, uint32_t *encodeLen)
{
    BSL_ASN1_Buffer asnArr[2] = {
        {BSL_ASN1_TAG_INTEGER, 32, (uint8_t *)r},
        {BSL_ASN1_TAG_INTEGER, 32, (uint8_t *)s}
    };

    BSL_ASN1_Template templ = {g_signTempl, sizeof(g_signTempl) / sizeof(g_signTempl[0])};
    return EncodeAsn1Template(&templ, asnArr, 2, encode, encodeLen);
}

int32_t CRYPT_EAL_DecodeSign_ex(const uint8_t *encode, uint32_t encodeLen, uint8_t *r, uint8_t *s)
{
    if (encode == NULL || encodeLen == 0 || r == NULL || s == NULL) {
        return CRYPT_NULL_INPUT;
    }

    // Decode ASN.1 sequence to get r and s components
    BSL_ASN1_Buffer asnArr[2] = {0};  // 2: r and s
    BSL_ASN1_Template templ = {g_signTempl, sizeof(g_signTempl) / sizeof(g_signTempl[0])};
    int32_t ret = DecodeAsn1Template(encode, encodeLen, &templ, asnArr, 2);  // 2: r and s
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (asnArr[0].len > 32 ||
        asnArr[1].len > 32) {
        return BSL_ASN1_ERR_DECODE_LEN;
    }
    memcpy(r + 32 - asnArr[0].len, asnArr[0].buff, asnArr[0].len);
    memcpy(s + 32 - asnArr[1].len, asnArr[1].buff, asnArr[1].len);

    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_GetSm2EncryptDataEncodeLen_ex(uint32_t xLen, uint32_t yLen, uint32_t hashLen, uint32_t dataLen,
    uint32_t *maxLen)
{
    if (maxLen == NULL || xLen > UINT32_MAX - 1 || yLen > UINT32_MAX - 1) {
        return CRYPT_INVALID_ARG;
    }
    uint32_t xEncodeLen = 0;
    uint32_t yEncodeLen = 0;
    uint32_t hashEncodeLen = 0;
    uint32_t cipherEncodeLen = 0;

    int32_t ret = BSL_ASN1_GetEncodeLen_ex(xLen + 1, &xEncodeLen); // + 1: if high bit is 1, should add a leading 0x00
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    ret = BSL_ASN1_GetEncodeLen_ex(yLen + 1, &yEncodeLen); // + 1: if high bit is 1, should add a leading 0x00
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    ret = BSL_ASN1_GetEncodeLen_ex(hashLen, &hashEncodeLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    ret = BSL_ASN1_GetEncodeLen_ex(dataLen, &cipherEncodeLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    if (xEncodeLen > UINT32_MAX - yEncodeLen ||
        (xEncodeLen + yEncodeLen) > UINT32_MAX - hashEncodeLen ||
        (xEncodeLen + yEncodeLen + hashEncodeLen) > UINT32_MAX - cipherEncodeLen) {
        return CRYPT_ENCODE_ERR_SM2_ENCRYPT_DATA_LEN_OVERFLOW;
    }

    // Calculate the total length of the encoded data
    ret = BSL_ASN1_GetEncodeLen_ex(xEncodeLen + yEncodeLen + hashEncodeLen + cipherEncodeLen, maxLen);
    return ret;
}

/**
 * Reference: GM/T 0009-2012 7.2
 * Define template for SM2 encryption data structure:
 * SM2Cipher ::= SEQUENCE {
 *     XCoordinate          INTEGER,
 *     YCoordinate          INTEGER,
 *     HASH                 OCTET STRING SIZE(32),
 *     CipherText           OCTET STRING
 * }
 */
static BSL_ASN1_TemplateItem g_sm2EncryptTempl[] = {
    {BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, 0, 0},
        {BSL_ASN1_TAG_INTEGER, 0, 1},           // x coordinate
        {BSL_ASN1_TAG_INTEGER, 0, 1},           // y coordinate
        {BSL_ASN1_TAG_OCTETSTRING, 0, 1},      // hash (c3)
        {BSL_ASN1_TAG_OCTETSTRING, 0, 1}       // ciphertext (c2)
};
#define SM2_ENCRYPT_DATA_ITEM_NUM 4

static int32_t CheckSm2EncryptData(const CRYPT_SM2_EncryptData *data)
{
    if (data == NULL) {
        return CRYPT_NULL_INPUT;
    }

    // Check x and y coordinate
    if (data->x == NULL || data->xLen == 0 || data->y == NULL || data->yLen == 0) {
        return CRYPT_INVALID_ARG;
    }

    // Check hash
    if (data->hash == NULL || data->hashLen == 0) {
        return CRYPT_INVALID_ARG;
    }

    // Check cipher
    if (data->cipher == NULL || data->cipherLen == 0) {
        return CRYPT_INVALID_ARG;
    }

    return CRYPT_SUCCESS;
}

int32_t CRYPT_EAL_EncodeSm2EncryptData_ex(const CRYPT_SM2_EncryptData *data, uint8_t *encode, uint32_t *encodeLen)
{
    int32_t ret = CheckSm2EncryptData(data);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (encode == NULL || encodeLen == NULL) {
        return CRYPT_NULL_INPUT;
    }

    BSL_ASN1_Buffer asnArr[SM2_ENCRYPT_DATA_ITEM_NUM] = {
        {BSL_ASN1_TAG_INTEGER, data->xLen, data->x},        // x coordinate
        {BSL_ASN1_TAG_INTEGER, data->yLen, data->y},        // y coordinate
        {BSL_ASN1_TAG_OCTETSTRING, data->hashLen, data->hash},       // hash
        {BSL_ASN1_TAG_OCTETSTRING, data->cipherLen, data->cipher}    // ciphertext
    };
    BSL_ASN1_Template templ = {g_sm2EncryptTempl, sizeof(g_sm2EncryptTempl) / sizeof(g_sm2EncryptTempl[0])};

    return EncodeAsn1Template(&templ, asnArr, SM2_ENCRYPT_DATA_ITEM_NUM, encode, encodeLen);
}

int32_t CRYPT_EAL_DecodeSm2EncryptData_ex(const uint8_t *encode, uint32_t encodeLen, CRYPT_SM2_EncryptData *data)
{
    int32_t ret = CheckSm2EncryptData(data);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (encode == NULL || encodeLen == 0) {
        return CRYPT_NULL_INPUT;
    }

    BSL_ASN1_Buffer asnArr[SM2_ENCRYPT_DATA_ITEM_NUM] = {0};
    BSL_ASN1_Template templ = {g_sm2EncryptTempl, sizeof(g_sm2EncryptTempl) / sizeof(g_sm2EncryptTempl[0])};
    ret = DecodeAsn1Template(encode, encodeLen, &templ, asnArr, SM2_ENCRYPT_DATA_ITEM_NUM);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    // Validate lengths
    if (asnArr[0].len > data->xLen || asnArr[1].len > data->yLen ||
        asnArr[2].len > data->hashLen ||   // 2: hash
        asnArr[3].len > data->cipherLen) { // 3: cipher
        return CRYPT_DECODE_BUFF_NOT_ENOUGH;
    }
    // 1: point xy
    memcpy(data->x + (data->xLen - asnArr[0].len), asnArr[0].buff, asnArr[0].len);
    memcpy(data->y + (data->yLen - asnArr[1].len), asnArr[1].buff, asnArr[1].len);
    memcpy(data->hash, asnArr[2].buff, asnArr[2].len);     // 2: hash
    memcpy(data->cipher, asnArr[3].buff, asnArr[3].len); // 3: cipher
    data->hashLen = asnArr[2].len;   // 2: hash
    data->cipherLen = asnArr[3].len; // 3: cipher

    return CRYPT_SUCCESS;
}
