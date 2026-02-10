#include "crypt_errno.h"
#include "crypt_eal_implprovider.h"

#include "sm2_local.h"
#include "log.h"

static int32_t CRYPT_SM2_KapComputeKey(const CRYPT_SM2_Ctx *selfCtx, const CRYPT_SM2_Ctx *peerCtx,
    uint8_t *out, uint32_t *outlen)
{
    (void)selfCtx;
    (void)peerCtx;
    (void)out;
    (void)outlen;
    LOG_ERROR("unsupport function");
    return CRYPT_NOT_SUPPORT;
}

const CRYPT_EAL_Func g_EalExchSm2[] = {
    {CRYPT_EAL_IMPLPKEYEXCH_EXCH, (CRYPT_EAL_ImplPkeyExch)CRYPT_SM2_KapComputeKey},
    CRYPT_EAL_FUNC_END
};
