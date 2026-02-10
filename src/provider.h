#ifndef PROVIDER_H
#define PROVIDER_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define CRYPT_EAL_ATTR "provider=SDFProv"

#define DEFAULT_PASS "12345678"
#define DEFAULT_PASS_LEN strlen(DEFAULT_PASS)

typedef struct EalProvCtx {
    void *libCtx;
} CRYPT_EAL_ProvCtx;

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // PROVIDER_H
