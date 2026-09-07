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

#ifndef SDF_ERR_H
#define SDF_ERR_H

/*
 * SDF standard return codes.
 *
 * These values follow the GM/T 0018 SDF interface convention and are kept in
 * tree so this provider can be built without a vendor SDK header package.
 */
#define SDR_OK                 0x00000000U
#define SDR_BASE               0x01000000U
#define SDR_UNKNOWERR          (SDR_BASE + 0x00000001U)
#define SDR_NOTSUPPORT         (SDR_BASE + 0x00000002U)
#define SDR_COMMFAIL           (SDR_BASE + 0x00000003U)
#define SDR_HARDFAIL           (SDR_BASE + 0x00000004U)
#define SDR_OPENDEVICE         (SDR_BASE + 0x00000005U)
#define SDR_OPENSESSION        (SDR_BASE + 0x00000006U)
#define SDR_PARDENY            (SDR_BASE + 0x00000007U)
#define SDR_KEYNOTEXIST        (SDR_BASE + 0x00000008U)
#define SDR_ALGNOTSUPPORT      (SDR_BASE + 0x00000009U)
#define SDR_ALGMODNOTSUPPORT   (SDR_BASE + 0x0000000AU)
#define SDR_PKOPERR            (SDR_BASE + 0x0000000BU)
#define SDR_SKOPERR            (SDR_BASE + 0x0000000CU)
#define SDR_SIGNERR            (SDR_BASE + 0x0000000DU)
#define SDR_VERIFYERR          (SDR_BASE + 0x0000000EU)
#define SDR_SYMOPERR           (SDR_BASE + 0x0000000FU)
#define SDR_STEPERR            (SDR_BASE + 0x00000010U)
#define SDR_FILESIZEERR        (SDR_BASE + 0x00000011U)
#define SDR_FILENOEXIST        (SDR_BASE + 0x00000012U)
#define SDR_FILEOFSERR         (SDR_BASE + 0x00000013U)
#define SDR_KEYTYPEERR         (SDR_BASE + 0x00000014U)
#define SDR_KEYERR             (SDR_BASE + 0x00000015U)
#define SDR_ENCDATAERR         (SDR_BASE + 0x00000016U)
#define SDR_RANDERR            (SDR_BASE + 0x00000017U)
#define SDR_PRKRERR            (SDR_BASE + 0x00000018U)
#define SDR_MACERR             (SDR_BASE + 0x00000019U)
#define SDR_FILEEXISTS         (SDR_BASE + 0x0000001AU)
#define SDR_FILEWERR           (SDR_BASE + 0x0000001BU)
#define SDR_NOBUFFER           (SDR_BASE + 0x0000001CU)
#define SDR_INARGERR           (SDR_BASE + 0x0000001DU)
#define SDR_OUTARGERR          (SDR_BASE + 0x0000001EU)
#define SDR_USERIDERR          (SDR_BASE + 0x0000001FU)

#endif /* SDF_ERR_H */
