#ifndef CRYPT_UTILS_H
#define CRYPT_UTILS_H

#include "bsl_params.h"
#include "crypt_eal_implprovider.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

#define PUT_UINT32_BE(v, p, i)               \
do {                                         \
    (p)[(i) + 0] = (uint8_t)((v) >> 24);     \
    (p)[(i) + 1] = (uint8_t)((v) >> 16);     \
    (p)[(i) + 2] = (uint8_t)((v) >>  8);     \
    (p)[(i) + 3] = (uint8_t)((v) >>  0);     \
} while (0)

/** 
 * Check whether conditions are met. If yes, an error code is returned.
 */ 
#define RETURN_RET_IF(condition, ret) \
    do {                              \
        if (condition) {              \
            return ret;               \
        }                             \
    } while (0)

#define GOTO_ERR_IF_EX(func, ret) do { \
        (ret) = (func); \
        if ((ret) != CRYPT_SUCCESS) { \
            goto ERR; \
        } \
    } while (0)

/**
 * Check whether conditions are met. If yes, an error code is returned.
 */
#define RETURN_RET_IF_ERR(func, ret)   \
    do {                               \
        (ret) = (func);                \
        if ((ret) != CRYPT_SUCCESS) {  \
            return ret;                \
        }                              \
    } while (0)

/**      
 * If src is not NULL, then execute the fun function. If the operation fails, go to the label ERR.
 */
#define GOTO_ERR_IF_SRC_NOT_NULL(dest, src, func, ret)                  \
    do {                                                    \
        if ((src) != NULL) {                                \
            (dest) = (func);                                \
            if ((dest) == NULL) {                           \
                goto ERR;                                   \
            }                                               \
        }                                                   \
    } while (0)

/**
 * @brief Calculate the hash value of the input data.
 *
 * @param id [IN] Hash Alg Id
 * @param hashData [IN] Hash data
 * @param size [IN] Size of hash data
 * @param out [OUT] Output hash value
 */
int32_t CRYPT_CalcHash_ex(CRYPT_MD_AlgId id, const CRYPT_ConstData *hashData, uint32_t size,
    uint8_t *out, uint32_t *outlen);

/**
 * @ingroup rsa
 * @brief mgf1 of PKCS1
 *
 * @param id [IN] Hash Alg Id
 * @param seed [IN] Seed
 * @param seedLen [IN] Seed length
 * @param mask [OUT] Mask
 * @param maskLen [IN] Mask length
 *
 * @retval CRYPT_SUCCESS on success
 */
int32_t CRYPT_Mgf1_ex(CRYPT_MD_AlgId id, const uint8_t *seed, const uint32_t seedLen,
    uint8_t *mask, uint32_t maskLen);

/** 
 * @brief Retrieves the process function callback and its arguments from a parameter list.
 *
 * @param params A pointer to the BSL_Param list containing the parameters.
 * @param processCb A pointer to a pointer to the process function callback.
 * @param args A pointer to a pointer to the process function arguments.
 * @return int32_t Returns CRYPT_SUCCESS if the operation is successful, otherwise an error code.
 */  
int32_t CRYPT_GetPkeyProcessParams_ex(BSL_Param *params, CRYPT_EAL_ProcessFuncCb *processCb, void **args);

static inline bool ParamIdIsValid(uint32_t id, const uint32_t *list, uint32_t num)
{   
    for (uint32_t i = 0; i < num; i++) {
        if (id == list[i]) {
            return true;
        }
    }
    return false;
}

typedef uint32_t (*GetUintCallBack)(const void *key);
static inline int32_t GetUintCtrl(const void *ctx, void *val, uint32_t len, GetUintCallBack getUint)
{
    if (val == NULL) {
        return CRYPT_NULL_INPUT;
    }
    if (len != sizeof(uint32_t)) {
        return CRYPT_INVALID_ARG;
    }
    *(uint32_t *)val = getUint(ctx);
    return CRYPT_SUCCESS;
}

static inline const BSL_Param *GetConstParamValue(const BSL_Param *params, int32_t type,
    uint8_t **value, uint32_t *valueLen)
{
    const BSL_Param *temp = BSL_PARAM_FindConstParam(params, type);
    if (temp != NULL) {
        *value = temp->value;
        if (valueLen != NULL) {
            *valueLen = temp->valueLen;
        }
    }
    return temp;
}

static inline BSL_Param *GetParamValue(BSL_Param *params, int32_t type, uint8_t **value, uint32_t *valueLen)
{
    BSL_Param *temp = BSL_PARAM_FindParam(params, type);
    if (temp != NULL) {
        *value = temp->value;
        if (valueLen != NULL) {
            *valueLen = temp->valueLen;
        }
    }
    return temp;
}

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // CRYPT_UTILS_H
