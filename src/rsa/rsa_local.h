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

#ifndef RSA_LOCAL_H
#define RSA_LOCAL_H

#include "sdf_dl.h"
#include "crypt_utils.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define HASH_MAX_MDSIZE  (64)

#define PARAMISNULL(a) ((a) == NULL || (a)->value == NULL)

#define BN_BITS_TO_BYTES(n) (((n) + 7) >> 3) /* @note: Calcute bytes form bits, bytes = (bits + 7) >> 3 */

#define RSA_MIN_MODULUS_BITS 1024
#define RSA_MAX_MODULUS_BITS (RSAref_MAX_BITS)
#define RSA_MIN_MODULUS_LEN ((RSA_MIN_MODULUS_BITS + 7) / 8)
#define RSA_MAX_MODULUS_LEN ((RSA_MAX_MODULUS_BITS + 7) / 8)

/**
 * @ingroup crypt_eal_pkey
 *
 * (For internal use)Set the padding mode of the RSA. The value 0 indicates that the padding mode is not set.
 */
typedef enum {
    EMSA_PKCSV15 = 1, /**< PKCS1-v1_5 complies with RFC8017 */
    EMSA_PSS,          /**< PSS complies with RFC8017 */
    RSAES_OAEP,          /**< OAEP complies with RFC8017 */
    RSAES_PKCSV15,       /**< RSAES_PKCSV15 complies with RFC8017 */
    RSA_NO_PAD,
    RSAES_PKCSV15_TLS, /* Specific RSA pkcs1.5 padding verification process
                          to prevent possible Bleichenbacher attacks */
} RSA_PadType;

/**
 * @ingroup crypt_types
 *
 * Pkcsv15 padding mode, when RSA is used for signature.
 */
typedef struct {
    CRYPT_MD_AlgId mdId; /**< ID of the hash algorithm during pkcsv15 padding */
} RSA_PkcsV15Para;

typedef struct {
    RSA_PadType type; /**< padding id */
    union {
        RSA_PkcsV15Para pkcsv15; /**< pkcsv15 padding mode */
        RSA_PadingPara pss;         /**< pss padding mode */
        RSA_PadingPara oaep; /**< oaep padding mode */
    } para;                            /**< padding mode combination, including pss and pkcsv15 */
    CRYPT_Data salt; // Used for the KAT test.
} RSAPad;

/* Custom RSA key structs (layout-compatible with SDF RSArefPublicKey/RSArefPrivateKey) */
#define SDF_RSA_MAX_KEY_LEN   256  /* RSAref_MAX_LEN */
#define SDF_RSA_MAX_PKEY_LEN  128  /* RSAref_MAX_PLEN */

typedef struct {
    unsigned int bits;
    unsigned char m[SDF_RSA_MAX_KEY_LEN];
    unsigned char e[SDF_RSA_MAX_KEY_LEN];
} RsaPubKey;

typedef struct {
    unsigned int bits;
    unsigned char m[SDF_RSA_MAX_KEY_LEN];
    unsigned char e[SDF_RSA_MAX_KEY_LEN];
    unsigned char d[SDF_RSA_MAX_KEY_LEN];
    unsigned char prime[2][SDF_RSA_MAX_PKEY_LEN];
    unsigned char pexp[2][SDF_RSA_MAX_PKEY_LEN];
    unsigned char coef[SDF_RSA_MAX_PKEY_LEN];
} RsaPrvKey;

typedef struct {
    uint32_t bits;   // length in bits of modulus
    uint8_t *e;
    uint32_t eLen;

    int32_t keyIndex;
    uint32_t keyUsage;     /* KEY_USAGE_SIGN (default) or KEY_USAGE_ENC */
    RsaPubKey *publicKey;
    RsaPrvKey *privateKey;

    void *hDeviceHandle;
    void *hSessionHandle;

    RSAPad pad;
    CRYPT_Data label; // Used for oaep padding

    uint8_t *pass;       /* SDF key password; NULL means not configured */
    uint32_t passLen;
} SDFP_RSA_Ctx;

/**
 * @ingroup rsa
 * @brief Obtain the valid length of the key.
 *
 * @param ctx [IN] Structure from which the key length is expected to be obtained
 *
 * @retval 0: The input is incorrect or the corresponding key structure does not have a valid key length.
 * @retval uint32_t: Valid key length
 */
uint32_t CRYPT_RSA_GetBits_ex(const SDFP_RSA_Ctx *ctx);

/**
 * @ingroup rsa 
 * @brief Set the PSS for the original data.
 *
 * @param ctx [IN] SDFP_RSA_Ctx
 * @param mdId [IN] pss Required Hash Alg Id
 * @param mgfId [IN] pss Internal hash Alg Id required by the mgf.
 * @param saltLen [IN] Length of the input salt.
 * @param data [IN] Original data
 * @param dataLen [IN] Length of the original data
 * @param pad [OUT] pss Output buffer
 * @param padLen [OUT] Maximum length of the array output by the PSS.
 *
 * @retval CRYPT_NULL_INPUT                 Error null pointer input
 * @retval CRYPT_RSA_ERR_PSS_SALT_DATA      The salt value does not meet the requirements.
 * @retval CRYPT_RSA_ERR_KEY_BITS           The key length does not meet the requirements.
 * @retval CRYPT_RSA_ERR_PSS_SALT_LEN       The salt length does not meet the requirements.
 * @retval CRYPT_RSA_BUFF_LEN_NOT_ENOUGH    The length of the reserved buffer is insufficient.
 * @retval CRYPT_MEM_ALLOC_FAIL             Memory allocation failure
 * @retval CRYPT_SUCCESS                    Succeeded in setting the PSS.
 */
int32_t CRYPT_RSA_SetPss_ex(SDFP_RSA_Ctx *ctx, CRYPT_MD_AlgId mdId, CRYPT_MD_AlgId mgfId,
    uint32_t saltLen, const uint8_t *data, uint32_t dataLen, uint8_t *pad, uint32_t padLen);

/**
 * @ingroup rsa
 * @brief Compare the original data from the PSS.
 *
 * @param ctx [IN] SDFP_RSA_Ctx
 * @param mdId [IN] pss Required the hash Alg Id
 * @param mgfId [IN] pss Internal hash Alg Id required by the mgf.
 * @param saltLen [IN] Salt value length
 * @param data [IN] Original data
 * @param dataLen [IN] Length of the original data
 * @param pad [IN] Data after PSS is set.
 * @param padLen [IN] Data length after PSS is set.
 *
 * @retval CRYPT_NULL_INPUT                 Invalid null pointer input
 * @retval CRYPT_RSA_ERR_PSS_SALT_DATA      The salt value does not meet the requirements.
 * @retval CRYPT_RSA_ERR_PSS_SALT_LEN       The salt length does not meet the requirements.
 * @retval CRYPT_RSA_BUFF_LEN_NOT_ENOUGH    The length required for padding does not match the input parameter.
 * @retval CRYPT_MEM_ALLOC_FAIL             Memory allocation failure
 * @retval CRYPT_SUCCESS                    pss comparison succeeded.
 */
int32_t CRYPT_RSA_VerifyPss_ex(SDFP_RSA_Ctx *ctx, CRYPT_MD_AlgId mdId, CRYPT_MD_AlgId mgfId,
    uint32_t saltLen, const uint8_t *data, uint32_t dataLen, const uint8_t *pad, uint32_t padLen);

/**
 * @ingroup rsa
 * @brief Set pkcsv1.5 padding.
 *
 * @param hashId [IN] the hash method required by pkcsv1.5 setting.
 * @param data [IN] Original data
 * @param dataLen [IN] Length of the original data
 * @param pad [OUT] Pointer to the array for receiving the padding.
 * @param padLen [IN] Array length for receiving padding.
 *
 * @retval CRYPT_NULL_INPUT                 Invalid null pointer input
 * @retval CRYPT_RSA_NO_KEY_INFO            The key information is insufficient.
 * @retval CRYPT_SECUREC_FAIL               The security function fails.
 * @retval CRYPT_RSA_BUFF_LEN_NOT_ENOUGH    The length required by the padding does not match the input parameter.
 * @retval CRYPT_RSA_ERR_INPUT_VALUE        The hash algorithm ID is not supported.
 * @retval CRYPT_SUCCESS                    The pkcsv1.5 padding is successfully set.
 */
int32_t CRYPT_RSA_SetPkcsV15Type1_ex(CRYPT_MD_AlgId hashId, const uint8_t *data, uint32_t dataLen,
    uint8_t *pad, uint32_t padLen);

/**
 * @ingroup rsa
 * @brief Verify pkcsv1.5 padding.
 *
 * @param hashId [IN] the hash method corresponding to pkcsv1.5 verification.
 * @param pad [IN] Data after padding
 * @param padLen [IN] Data length after padding
 * @param data [IN] Original data
 * @param dataLen [IN] Length of the original data
 *
 * @retval CRYPT_NULL_INPUT                 Invalid null pointer input
 * @retval CRYPT_RSA_ERR_PKCSV15_SALT_DATA  Incorrect padding value.
 * @retval CRYPT_SECUREC_FAIL               Security Function Failure
 * @retval CRYPT_RSA_BUFF_LEN_NOT_ENOUGH    The length required for padding does not match the input parameter.
 * @retval CRYPT_RSA_ERR_INPUT_VALUE        The hash algorithm ID is not supported.
 * @retval CRYPT_SUCCESS                    Verify pkcsv1.5 is padded successfully.
 */
int32_t CRYPT_RSA_VerifyPkcsV15Type1_ex(CRYPT_MD_AlgId hashId, const uint8_t *pad, uint32_t padLen,
    const uint8_t *data, uint32_t dataLen);

/**
 * @ingroup rsa
 * @brief Obtain the maximum length of RSA signature data.
 *
 * @param ctx [IN] Maximum length of the RSA signature data that is expected to be obtained
 *
 * @retval 0        The input is incorrect or the corresponding key structure does not contain valid key information.
 * @retval uint32_t Maximum length of the signature data
 */
uint32_t CRYPT_RSA_GetSignLen_ex(const SDFP_RSA_Ctx *ctx);

/**
 * @ingroup rsa
 * @brief oaep padding
 *
 * @param hashMethod [IN] Hash method. Only sha1, sha244, sha256, sha384, and sha512 are supported.
 * @param mgfMethod [IN] Hash method required by mgf
 * @param in [IN] Original data
 * @param inLen [IN] Original data length
 * @param param [IN] oaep parameter, which can be null
 * @param paramLen [IN] oaep Parameter length
 * @param pad [IN] Data after padding
 * @param padLen [IN] Data length after padding
 *
 * @retval CRYPT_NULL_INPUT                 Error null pointer input
 * @retval CRYPT_RSA_ERR_INPUT_VALUE        The entered value does not meet the calculation conditions.
 * @retval CRYPT_SECUREC_FAIL               A security function error occurs.
 * @retval CRYPT_MEM_ALLOC_FAIL             Memory allocation failure
 * @retval CRYPT_RSA_BUFF_LEN_NOT_ENOUGH    Outbuf Insufficient
 * */
int32_t CRYPT_RSA_SetPkcs1Oaep_ex(SDFP_RSA_Ctx *ctx, const uint8_t *in, uint32_t inLen,
    uint8_t *pad, uint32_t padLen);

/**
 * @ingroup rsa
 * @brief Verify the oaep padding.
 *
 * @param pad [IN] oaep parameter, which can be null
 * @param in [IN] Data after padding
 * @param inLen [IN] Data length after padding
 * @param param [IN] oaep parameter, which can be null
 * @param paramLen [IN] oaep Parameter length
 * @param msg [IN] Data after the de-padding
 * @param msgLen [IN/OUT] The input parameter is the length of the msg buffer,
 *                        and the output parameter is the length of the msg after the de-padding.
 *
 * @retval CRYPT_NULL_INPUT             Error null pointer input
 * @retval CRYPT_RSA_ERR_INPUT_VALUE    The entered value does not meet the calculation conditions.
 * @retval CRYPT_SECUREC_FAIL           A security function error occurs.
 * @retval CRYPT_MEM_ALLOC_FAIL         Memory allocation failure
 * */
int32_t CRYPT_RSA_VerifyPkcs1Oaep_ex(RSA_PadingPara *pad, const uint8_t *in, uint32_t inLen,
    const uint8_t *param, uint32_t paramLen, uint8_t *msg, uint32_t *msgLen);

int32_t CRYPT_RSA_SetPkcsV15Type2_ex(SDFP_RSA_Ctx *ctx, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t outLen);

int32_t CRYPT_RSA_VerifyPkcsV15Type2_ex(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t *outLen);

int32_t CRYPT_RSA_VerifyPkcsV15Type2TLS_ex(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t *outLen);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // RSA_LOCAL_H
