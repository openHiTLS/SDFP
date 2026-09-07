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

/*
 * SDFP Provider - Public API definitions.
 *
 * This header is the ONLY public interface of the SDFP provider library.
 * Include it from demo programs, external consumers, or any code that
 * needs to configure and load the SDFP provider.
 */
#ifndef SDFP_H
#define SDFP_H

/* ---- Provider load parameters (passed via BSL_Param to ProviderLoad) ---- */

/* Path to the SDF shared library (e.g. "/usr/lib/libsdf.so").
 * Type: BSL_PARAM_TYPE_OCTETS, value = path string, len = strlen(path). */
#define SDFP_PARAM_SDF_LIB_PATH  102

/* ECC internal key index for SDF internal ECC key operations.
 * Type: BSL_PARAM_TYPE_UINT32, value = uint32_t. */
#define SDFP_PARAM_ECC_KEY_INDEX  200

/* ECC device key password for GetPrivateKeyAccessRight.
 * Type: BSL_PARAM_TYPE_OCTETS, value = password bytes, len = password length.
 * Required for ECC internal private-key access operations. */
#define SDFP_PARAM_ECC_KEY_PASS   201

/* SM4 KEK index for SM4 KEK/internal mode.
 * Type: BSL_PARAM_TYPE_UINT32, value = uint32_t. */
#define SDFP_PARAM_SM4_KEY_INDEX  202

/* SM4 key password reserved for SDF implementations that protect SM4 keys.
 * Type: BSL_PARAM_TYPE_OCTETS, value = password bytes, len = password length. */
#define SDFP_PARAM_SM4_KEY_PASS   203

/* ---- Provider-specific Ctrl commands ----
 *
 * These IDs are passed to openHiTLS CRYPT_EAL_PkeyCtrl or
 * CRYPT_EAL_CipherCtrl when selecting SDF internal keys or KEK mode.
 */
#define CRYPT_CTRL_KEY_INDEX           101  /* uint32_t: internal key index */
#define CRYPT_CTRL_KEY_USAGE           103  /* uint32_t: KEY_USAGE_* */
#define CRYPT_CTRL_GET_KEY_INDEX       104  /* uint32_t * */
#define CRYPT_CTRL_GET_KEY_USAGE       105  /* uint32_t * */
#define CRYPT_CTRL_KEY_PASS            106  /* uint8_t *, len: private-key password */
/* CRYPT_CTRL_SET_SM2_SERVER is an openHiTLS enum, do not redefine it here. */
#define CRYPT_CTRL_EXCH_SET_TMP_PUBKEY 108  /* uint8_t[65]: 04||x||y */
#define CRYPT_CTRL_EXCH_GET_TMP_PUBKEY 109  /* uint8_t[65]: 04||x||y */

#define CRYPT_CTRL_SET_KEK_ID          110  /* uint32_t: select SM4 KEK mode */
#define CRYPT_CTRL_GEN_DEK_WITH_KEK    111  /* output buffer: wrapped DEK */
/* CRYPT_CTRL_REINIT_STATUS is an openHiTLS enum, do not redefine it here. */

#define KEY_USAGE_SIGN  0   /* Default: sign key pair */
#define KEY_USAGE_ENC   1   /* Encrypt key pair */
#define KEY_USAGE_EXCH  2   /* Key exchange */

#define SDFP_INVALID_KEY_INDEX  0  /* No internal key index set */

#endif /* SDFP_H */
