#ifndef BSL_ASN1_INTERNAL_H
#define BSL_ASN1_INTERNAL_H

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**  
 * @ingroup bsl_asn1
 * @brief Calculate the total encoding length for a ASN.1 type through the content length.
 *
 * @param contentLen [IN] The length of the content to be encoded.
 * @param encodeLen [OUT] The total number of bytes needed for DER encoding.
 * @retval  BSL_SUCCESS, success.
 *          Other error codes see the bsl_errno.h.
 */
int32_t BSL_ASN1_GetEncodeLen_ex(uint32_t contentLen, uint32_t *encodeLen); 

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // BSL_ASN1_INTERNAL_H
