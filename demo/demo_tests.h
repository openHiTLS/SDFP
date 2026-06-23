#ifndef DEMO_TESTS_H
#define DEMO_TESTS_H

#include "crypt_types.h"

CRYPT_EAL_LibCtx *Demo_GetLibCtx(void);
void Demo_FreeLibCtx(void);

int Provider_Init(void);
int Provider_InitExternal(void);
int Provider_InitInternal(void);
int Provider_Unload(void);

int test_sm3_hash(void);
int test_sm4_ecb(void);
int test_sm4_cbc(void);
int test_sm4_kek_cmd_cross(void);
int test_sm4_internal_cross(void);
int test_sm4_gcm(void);
int test_sm2_encrypt(void);
int test_sm2_sign(void);
int test_sm2_sign_cmd_internal_cross(void);
int test_sm2_encrypt_cmd_internal_cross(void);
int test_sm2_exchange_cmd_internal_access_control(void);
int test_sm2_sign_internal_cross(void);
int test_sm2_encrypt_internal_cross(void);
int test_sm2_exchange_internal_access_control(void);

#endif /* DEMO_TESTS_H */
