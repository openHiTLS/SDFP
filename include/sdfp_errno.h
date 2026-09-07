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

#ifndef SDFP_ERRNO_H
#define SDFP_ERRNO_H

/**
 * @brief SDFP project-specific error codes.
 *
 * These error codes are returned by the SDFP provider library itself,
 * as opposed to SDR_xxx codes which originate from the SDF device.
 * Range 0x01xxxxxx is used to avoid collision with SDR (0x00xxxxxx)
 * and BSL/CRYPT error code ranges.
 */

#define SDFP_SUCCESS               0            /* Operation succeeded */
#define SDFP_ERR_NOT_LOADED        0x01000001   /* SDF library not loaded / function pointer is NULL */
#define SDFP_ERR_LOAD_FAILED       0x01000002   /* SDF library loaded failed */
#define SDFP_ERR_DLSYM_FAILED      0x01000003   /* SDF library dlsym failed */
#define SDFP_ERR_NULL_INPUT        0x01000004   /* SDF library null input failed */

/* Session & Device */
#define SDFP_ERR_OPEN_DEVICE       0x01000005   /* SDF_OpenDevice failed */
#define SDFP_ERR_OPEN_SESSION      0x01000006   /* SDF_OpenSession failed */

/* Key Generation & Export */
#define SDFP_ERR_GEN_KEYPAIR       0x01000007   /* SDF_GenerateKeyPair failed */
#define SDFP_ERR_EXPORT_PUB_KEY    0x01000008   /* SDF_ExportSignPublicKey / ExportEncPublicKey failed */

/* Key Access Rights */
#define SDFP_ERR_GET_PRIV_ACCESS   0x01000009   /* SDF_GetPrivateKeyAccessRight failed */
#define SDFP_ERR_RELEASE_PRIV_ACCESS 0x0100000A /* SDF_ReleasePrivateKeyAccessRight failed */

/* SM2 Crypto Operations */
#define SDFP_ERR_SIGN              0x0100000B   /* SDF sign operation failed */
#define SDFP_ERR_VERIFY            0x0100000C   /* SDF verify operation failed */
#define SDFP_ERR_ENCRYPT           0x0100000D   /* SDF encrypt operation failed */
#define SDFP_ERR_DECRYPT           0x0100000E   /* SDF decrypt operation failed */

/* RSA Raw Key Operations */
#define SDFP_ERR_PUB_KEY_OP        0x0100000F   /* SDF PublicKeyOperation_RSA failed */
#define SDFP_ERR_PRIV_KEY_OP       0x01000010   /* SDF PrivateKeyOperation_RSA failed */

/* Random & Hash */
#define SDFP_ERR_GEN_RANDOM        0x01000011   /* SDF_GenerateRandom failed */
#define SDFP_ERR_HASH              0x01000012   /* SDF Hash operation failed */

/* Key Exchange */
#define SDFP_ERR_KEY_EXCHANGE      0x01000013   /* SDF key exchange / agreement failed */

/* Key Password */
#define SDFP_ERR_MISSING_KEY_PASS  0x01000014   /* SDF private key password is required */
#define SDFP_ERR_GET_KEK_ACCESS    0x01000015   /* SDF_GetKEKAccessRight failed */
#define SDFP_ERR_RELEASE_KEK_ACCESS 0x01000016  /* SDF_ReleaseKEKAccessRight failed */

#endif /* SDFP_ERRNO_H */
