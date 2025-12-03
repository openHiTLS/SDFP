#ifndef CRYPT_ENCODE_INTERNAL_H
#define CRYPT_ENCODE_INTERNAL_H

#ifdef __cplusplus
extern "C" {
#endif /* __cpluscplus */

/**
 * Get the maximum length of the signature data.
 *
 * @param rLen [in] The length of r.
 * @param sLen [in] The length of s.
 * @param maxLen [out] The maximum length of the signature data.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_GetSignEncodeLen_ex(uint32_t rLen, uint32_t sLen, uint32_t *maxLen);

/**
 * Encode the signature data by big number.
 *
 * @param r [in] The r value.
 * @param s [in] The s value.
 * @param encode [out] The encoded data.
 * @param encodeLen [out] The length of the encoded data.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_EncodeSign_ex(const uint8_t *r, const uint8_t *s, uint8_t *encode, uint32_t *encodeLen);

/**
 * Decode the signature data to big number.
 *
 * @param encode [in] The encoded data.
 * @param encodeLen [in] The length of the encoded data.
 * @param r [out] The r value.
 * @param s [out] The s value.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_DecodeSign_ex(const uint8_t *encode, uint32_t encodeLen, uint8_t *r, uint8_t *s);

typedef struct {
    uint8_t *x;         // XCoordinate
    uint8_t *y;         // YCoordinate
    uint8_t *hash;      // HASH
    uint8_t *cipher;    // CipherText
    uint32_t xLen;
    uint32_t yLen;
    uint32_t hashLen;
    uint32_t cipherLen;
} CRYPT_SM2_EncryptData;

/**
 * Get the length of the SM2 encoded data.
 *
 * @param xLen [in] The length of the x coordinate.
 * @param yLen [in] The length of the y coordinate.
 * @param hashLen [in] The length of the hash.
 * @param dataLen [in] The length of the data.
 * @param maxLen [out] The length of the SM2 encoded data.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_GetSm2EncryptDataEncodeLen_ex(uint32_t xLen, uint32_t yLen, uint32_t hashLen, uint32_t dataLen,
    uint32_t *maxLen);

/**
 * Encode the SM2 encrypt data.
 *
 * @param data [in] The SM2 encrypt data.
 * @param encode [out] The encoded data.
 * @param encodeLen [out] The length of the encoded data.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_EncodeSm2EncryptData_ex(const CRYPT_SM2_EncryptData *data, uint8_t *encode, uint32_t *encodeLen);

/**
 * Decode the SM2 encrypt data.
 *
 * @param encode [in] The encoded data.
 * @param encodeLen [in] The length of the encoded data.
 * @param data [out] The SM2 encrypt data.
 * @return: CRYPT_SUCCESS: Success, other: Error.
 */
int32_t CRYPT_EAL_DecodeSm2EncryptData_ex(const uint8_t *encode, uint32_t encodeLen, CRYPT_SM2_EncryptData *data);

#ifdef __cplusplus
}
#endif

#endif // CRYPT_ENCODE_INTERNAL_H
