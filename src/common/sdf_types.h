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

#ifndef SDF_TYPES_H
#define SDF_TYPES_H

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned char BYTE;
typedef unsigned char CHAR;
typedef int LONG;
typedef unsigned int ULONG;
typedef unsigned int FLAGS;
typedef CHAR *LPSTR;
typedef void *HANDLE;

typedef struct DeviceInfo_st {
    CHAR IssuerName[40];
    CHAR DeviceName[16];
    CHAR DeviceSerial[16];
    ULONG DeviceVersion;
    ULONG StandardVersion;
    ULONG AsymAlgAbility[2];
    ULONG SymAlgAbility;
    ULONG HashAlgAbility;
    ULONG BufferSize;
} DEVICEINFO;

#define SGD_SM1_ECB   0x00000101U
#define SGD_SM1_CBC   0x00000102U
#define SGD_SM1_CFB   0x00000104U
#define SGD_SM1_OFB   0x00000108U
#define SGD_SM1_MAC   0x00000110U

#define SGD_SSF33_ECB 0x00000201U
#define SGD_SSF33_CBC 0x00000202U
#define SGD_SSF33_CFB 0x00000204U
#define SGD_SSF33_OFB 0x00000208U
#define SGD_SSF33_MAC 0x00000210U

#define SGD_SM4_ECB   0x00000401U
#define SGD_SM4_CBC   0x00000402U
#define SGD_SM4_CFB   0x00000404U
#define SGD_SM4_OFB   0x00000408U
#define SGD_SM4_MAC   0x00000410U
#define SGD_SM4_CTR   0x00000420U
#define SGD_SM4_GCM   0x02000400U

#define SGD_RSA       0x00010000U
#define SGD_SM2_1     0x00020200U
#define SGD_SM2_2     0x00020400U
#define SGD_SM2_3     0x00020800U

#define SGD_SM3       0x00000001U
#define SGD_SHA1      0x00000002U
#define SGD_SHA224    0x00000003U
#define SGD_SHA256    0x00000004U
#define SGD_SHA384    0x00000005U
#define SGD_SHA512    0x00000006U

#define RSAref_MAX_BITS  2048
#define RSAref_MAX_LEN   ((RSAref_MAX_BITS + 7) / 8)
#define RSAref_MAX_PBITS ((RSAref_MAX_BITS + 1) / 2)
#define RSAref_MAX_PLEN  ((RSAref_MAX_PBITS + 7) / 8)

typedef struct RSArefPublicKey_st {
    ULONG bits;
    BYTE m[RSAref_MAX_LEN];
    BYTE e[RSAref_MAX_LEN];
} RSArefPublicKey;

typedef struct RSArefPrivateKey_st {
    ULONG bits;
    BYTE m[RSAref_MAX_LEN];
    BYTE e[RSAref_MAX_LEN];
    BYTE d[RSAref_MAX_LEN];
    BYTE prime[2][RSAref_MAX_PLEN];
    BYTE pexp[2][RSAref_MAX_PLEN];
    BYTE coef[RSAref_MAX_PLEN];
} RSArefPrivateKey;

#define ECCref_MAX_BITS 512
#define ECCref_MAX_LEN  ((ECCref_MAX_BITS + 7) / 8)

typedef struct ECCrefPublicKey_st {
    ULONG bits;
    BYTE x[ECCref_MAX_LEN];
    BYTE y[ECCref_MAX_LEN];
} ECCrefPublicKey;

typedef struct ECCrefPrivateKey_st {
    ULONG bits;
    BYTE K[ECCref_MAX_LEN];
} ECCrefPrivateKey;

typedef struct ECCCipher_st {
    BYTE x[ECCref_MAX_LEN];
    BYTE y[ECCref_MAX_LEN];
    BYTE M[32];
    ULONG L;
    BYTE C[];
} ECCCipher;

typedef struct ECCSignature_st {
    BYTE r[ECCref_MAX_LEN];
    BYTE s[ECCref_MAX_LEN];
} ECCSignature;

#ifdef __cplusplus
}
#endif

#endif /* SDF_TYPES_H */
