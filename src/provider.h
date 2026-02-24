#ifndef PROVIDER_H
#define PROVIDER_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define CRYPT_EAL_ATTR "provider=SDFProv"

#define DEFAULT_PASS "12345678"
#define DEFAULT_PASS_LEN 8

/* Provider-specific parameter IDs for BSL_Param */
#define CRYPT_CTRL_PASS                100
#define CRYPT_CTRL_KEY_INDEX           101
#define CRYPT_CTRL_LIB_PATH            102
#define CRYPT_CTRL_KEY_USAGE           103
#define CRYPT_CTRL_GET_KEY_INDEX       104
#define CRYPT_CTRL_GET_KEY_USAGE       105
#define CRYPT_CTRL_KEY_PASS            106  /* Set private key password (uint8_t *, len) */
#define CRYPT_CTRL_SET_SM2_SERVER      107  /* uint32_t: 1=sponsor(initiator), 0=responder(default) */
#define CRYPT_CTRL_EXCH_SET_TMP_PUBKEY 108  /* uint8_t[65]: set ephemeral public key (04||x||y) */
#define CRYPT_CTRL_EXCH_GET_TMP_PUBKEY 109  /* uint8_t[65]: get ephemeral public key (04||x||y) */

/* SM4/symmetric cipher Ctrl commands */
#define CRYPT_CTRL_SET_KEK_ID          110  /* uint32_t: set KEK index (switches to KEK_SRC mode) */
#define CRYPT_CTRL_GEN_DEK_WITH_KEK    111  /* Generate DEK via SDF_GenerateKeyWithKEK; val=wrapped key out buf */
#define CRYPT_CTRL_SET_TAG             112  /* AEAD decrypt: set expected tag (uint8_t*, tagLen) before InitCtx */
#define CRYPT_CTRL_REINIT_STATUS       113  /* Reinit cipher with new IV, retaining existing key */

typedef enum {
    KEY_SRC_RAW = 0,
    KEY_SRC_KEK = 1,
} SM4_KeySource;

#define KEY_USAGE_SIGN  0   /* Default: sign key pair */
#define KEY_USAGE_ENC   1   /* Encrypt key pair */
#define KEY_USAGE_EXCH  2   /* Key exchange */

#define SDFP_INVALID_KEY_INDEX  (-1)  /* No internal key index set */

typedef struct EalProvCtx {
    void *libCtx;
    void *hDeviceHandle;  /* SDF device handle, opened once at provider init */
    char *sdfLibPath;    /* Deep-copied SDF library path */
    uint8_t *pass;       /* SDF key password, NULL means use DEFAULT_PASS */
    uint32_t passLen;
} CRYPT_EAL_ProvCtx;

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // PROVIDER_H
