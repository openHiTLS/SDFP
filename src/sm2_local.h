#ifndef SM2_LOCAL_H
#define SM2_LOCAL_H

#include "sdf_dl.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define SM2_MAX_ID_BITS 65535
#define SM2_MAX_ID_LENGTH (SM2_MAX_ID_BITS / 8)
#define SM3_MD_SIZE 32
#define SM2_POINT_SINGLE_COORDINATE_LEN 32
#define SM2_POINT_COORDINATE_LEN 65

/* Custom ECC key structs (layout-compatible with SDF ECCrefPublicKey/ECCrefPrivateKey) */
#define ECC_MAX_KEY_LEN 64  /* ECCref_MAX_LEN */

typedef struct {
    unsigned int bits;
    unsigned char x[ECC_MAX_KEY_LEN];
    unsigned char y[ECC_MAX_KEY_LEN];
} EccPubKey;

typedef struct {
    unsigned int bits;
    unsigned char K[ECC_MAX_KEY_LEN];
} EccPrvKey;

typedef struct {
    uint32_t KeyIndex;
    uint32_t keyUsage;     /* KEY_USAGE_SIGN (default) or KEY_USAGE_ENC */
    EccPubKey *PublicKey;
    EccPrvKey *PrivateKey;
    uint8_t *userId;   // User ID
    uint32_t userIdLen;   // the length of User ID

    void *hDeviceHandle;
    void *hSessionHandle;

    uint8_t *pass;       /* SDF key password, NULL means use DEFAULT_PASS */
    uint32_t passLen;

    /* Key exchange state */
    int32_t server;             /* 1=sponsor(initiator), 0=responder(default) */
    EccPubKey *tmpPubKey;    /* Self ephemeral public key (output of GENKEY) */
    void *hAgreementHandle;     /* Sponsor only: SDF agreement handle */
} SDFP_SM2_Ctx;

/**
 * @ingroup sm2
 * @brief sm2 Obtain the key length.
 *
 * @param ctx [IN] sm2 context structure
 *
 * @retval 0        The input is incorrect or the corresponding key structure does not contain valid key length.
 * @retval uint32_t Valid key length
 */
uint32_t CRYPT_SM2_GetBits_ex(const SDFP_SM2_Ctx *ctx);

/**
 * @ingroup sm2
 * @brief sm2 obtain the length of the signature data, in bytes.
 *
 * @param ctx [IN] sm2 context structure
 *
 * @retval 0        The input is incorrect or the corresponding key structure does not contain valid parameter data.
 * @retval uint32_t Length required for valid signature data
 */
uint32_t CRYPT_SM2_GetSignLen_ex(const SDFP_SM2_Ctx *ctx);

/**
 * @ingroup sm2
 * @brief sm2 get security bits
 *   
 * @param ctx [IN] sm2 Context structure
 *       
 * @retval security bits
 */
int32_t CRYPT_SM2_GetSecBits_ex(const SDFP_SM2_Ctx *ctx);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // SM2_LOCAL_H
