#ifndef PROVIDERIMPL_H
#define PROVIDERIMPL_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

extern const CRYPT_EAL_Func g_EalKeyMgmtSm2[];
extern const CRYPT_EAL_Func g_EalSignSm2[];
extern const CRYPT_EAL_Func g_EalAsymCipherSm2[];
extern const CRYPT_EAL_Func g_EalExchSm2[];

extern const CRYPT_EAL_Func g_EalKeyMgmtRsa[];
extern const CRYPT_EAL_Func g_EalSignRsa[];
extern const CRYPT_EAL_Func g_EalAsymCipherRsa[];

extern const CRYPT_EAL_Func g_EalMdSm3[];
extern const CRYPT_EAL_Func g_EalCipherSm4[];
extern const CRYPT_EAL_Func g_EalCipherSm4Gcm[];

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // PROVIDERIMPL_H
