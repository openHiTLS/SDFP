#ifndef CRYPT_LOCAL_TYPES_H
#define CRYPT_LOCAL_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/* length function */
typedef int32_t (*GetLenFunc)(const void *ctx);

typedef enum {
    CRYPT_PKEY_CHECK_KEYPAIR = 1, /**< Check the key pair. */
    CRYPT_PKEY_CHECK_PRVKEY = 2,  /**< Check the private key. */
    CRYPT_PKEY_CHECK_MAX,
} CRYPT_KeyCheckType;

/** 
 * @ingroup crypt_eal_pkey
 *  
 * Structure of the PSS padding mode when RSA is used for signature
 */ 
typedef struct {
    int32_t saltLen;               /**< pss salt length. -1 indicates hashLen, -2 indicates MaxLen, -3 is AutoLen */
    CRYPT_MD_AlgId mdId;           /**< pss mdid when padding */
    CRYPT_MD_AlgId mgfId;          /**< pss mgfid when padding */
} RSA_PadingPara;

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // CRYPT_LOCAL_TYPES_H
