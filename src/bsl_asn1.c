#include "bsl_sal.h"
#include "bsl_errno.h"

#define BSL_ASN1_DEFINITE_MAX_CONTENT_OCTET_NUM 0x7F // 127

static uint8_t GetOctetNumOfUint(uint64_t number)
{
    uint8_t cnt = 0;
    for (uint64_t i = number; i != 0; i >>= 8) { // one byte = 8 bits
        cnt++;
    }
    return cnt;
}

static uint8_t GetLenOctetNum(uint32_t contentOctetNum)
{
    return contentOctetNum <= BSL_ASN1_DEFINITE_MAX_CONTENT_OCTET_NUM ? 1 : 1 + GetOctetNumOfUint(contentOctetNum);
}

int32_t BSL_ASN1_GetEncodeLen_ex(uint32_t contentLen, uint32_t *encodeLen)
{
    if (encodeLen == NULL) {
        return BSL_NULL_INPUT;
    }
    uint8_t lenOctetNum = GetLenOctetNum(contentLen);
    if (contentLen > (UINT32_MAX - lenOctetNum - 1)) {
        return BSL_ASN1_ERR_LEN_OVERFLOW;
    }

    *encodeLen = 1 + lenOctetNum + contentLen;
    return BSL_SUCCESS;
}  
