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

#ifndef PROVIDER_H
#define PROVIDER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/* Debug logging: compile with -DSDFP_DEBUG to enable. */
#ifdef SDFP_DEBUG
#  include <stdio.h>
#  define SDFP_LOG(code) \
    fprintf(stderr, "[SDFP] %s:%d err=0x%x\n", __func__, __LINE__, (unsigned int)(code))
#else
#  define SDFP_LOG(code) ((void)(code))
#endif

#define CRYPT_EAL_ATTR "provider=SDFProv"

#include "sdfp.h"

typedef enum {
    KEY_SRC_RAW = 0,
    KEY_SRC_KEK = 1,
} SM4_KeySource;

typedef struct EalProvCtx {
    void *libCtx;
    void *hDeviceHandle;  /* SDF device handle, opened once at provider init */
    char *sdfLibPath;    /* Deep-copied SDF library path */
    int32_t eccKeyIndex;  /* ECC internal key index default; 0 means unset */
    uint8_t *eccPass;     /* ECC internal private-key password; NULL means not configured */
    uint32_t eccPassLen;
    uint32_t sm4KeyIndex; /* SM4 KEK index default; 0 means unset */
    uint8_t *sm4Pass;     /* SM4 key password, if required by a vendor implementation */
    uint32_t sm4PassLen;
} CRYPT_EAL_ProvCtx;

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // PROVIDER_H
