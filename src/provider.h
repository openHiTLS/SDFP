#ifndef PROVIDER_H
#define PROVIDER_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define CRYPT_EAL_ATTR "provider=SDFProv"

#define DEFAULT_PASS "12345678"
#define DEFAULT_PASS_LEN 8

/* Provider-specific parameter IDs for BSL_Param */
#define CRYPT_PARAM_SDF_PASS        100
#define CRYPT_PARAM_SDF_KEY_INDEX   101

typedef struct EalProvCtx {
    void *libCtx;
    uint8_t *pass;       /* SDF key password, NULL means use DEFAULT_PASS */
    uint32_t passLen;
} CRYPT_EAL_ProvCtx;

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // PROVIDER_H
