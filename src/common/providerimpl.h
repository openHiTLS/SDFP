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
