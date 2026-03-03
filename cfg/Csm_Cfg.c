/**
 * \file    Csm_Cfg.c
 * \brief   AUTOSAR Crypto Service Manager – Configuration Source
 *
 * Contains the static (const) configuration data for the CSM module.
 * In a real AUTOSAR project this file is generated from ARXML by the
 * configuration tool.  This example provides a minimal working
 * configuration that exercises the main CSM features.
 *
 * \par     Specification Reference
 *          AUTOSAR_CP_SWS_CryptoServiceManager R24-11, Chapter 10
 *
 * [SWS_Csm_01074] CsmJob containers
 * [SWS_Csm_01079] CsmKey containers
 * [SWS_Csm_01081] CsmQueue containers
 */

/*=============================================================================
 *  Includes
 *===========================================================================*/
#include "Csm_Cfg.h"

/*=============================================================================
 *  Primitive Info (static, const)
 *===========================================================================*/

/**
 * Example primitive info definitions – one per service type that is
 * configured.  In a generated configuration there would be one per
 * unique (service, algorithm, mode) tuple.
 */
static const Crypto_PrimitiveInfoType Csm_PrimitiveInfo_Hash =
{
    32U,                        /* resultLength (e.g. SHA-256 => 32 bytes) */
    CRYPTO_HASH,                /* service */
    CRYPTO_ALGOFAM_SHA2_256,    /* algorithm */
    CRYPTO_ALGOFAM_NOT_SET,     /* secondaryAlgorithm */
    CRYPTO_ALGOMODE_NOT_SET     /* mode */
};

static const Crypto_PrimitiveInfoType Csm_PrimitiveInfo_MacGen =
{
    16U,                        /* resultLength */
    CRYPTO_MACGENERATE,         /* service */
    CRYPTO_ALGOFAM_AES,         /* algorithm */
    CRYPTO_ALGOFAM_NOT_SET,     /* secondaryAlgorithm */
    CRYPTO_ALGOMODE_CMAC        /* mode */
};

static const Crypto_PrimitiveInfoType Csm_PrimitiveInfo_Encrypt =
{
    0U,                         /* resultLength (variable) */
    CRYPTO_ENCRYPT,             /* service */
    CRYPTO_ALGOFAM_AES,         /* algorithm */
    CRYPTO_ALGOFAM_NOT_SET,     /* secondaryAlgorithm */
    CRYPTO_ALGOMODE_CBC         /* mode */
};

static const Crypto_PrimitiveInfoType Csm_PrimitiveInfo_Random =
{
    0U,                         /* resultLength (variable) */
    CRYPTO_RANDOMGENERATE,      /* service */
    CRYPTO_ALGOFAM_RNG,         /* algorithm */
    CRYPTO_ALGOFAM_NOT_SET,     /* secondaryAlgorithm */
    CRYPTO_ALGOMODE_CTRDRBG     /* mode */
};

/*=============================================================================
 *  Job Primitive Info (static, const)
 *===========================================================================*/

static const Crypto_JobPrimitiveInfoType Csm_JobPrimitiveInfo_0 =
{
    0U,                             /* callbackId */
    &Csm_PrimitiveInfo_Hash,       /* primitiveInfo */
    0U,                             /* cryIfKeyId */
    CRYPTO_PROCESSING_ASYNC         /* processingType */
};

static const Crypto_JobPrimitiveInfoType Csm_JobPrimitiveInfo_1 =
{
    1U,                             /* callbackId */
    &Csm_PrimitiveInfo_MacGen,     /* primitiveInfo */
    1U,                             /* cryIfKeyId */
    CRYPTO_PROCESSING_ASYNC         /* processingType */
};

static const Crypto_JobPrimitiveInfoType Csm_JobPrimitiveInfo_2 =
{
    2U,                             /* callbackId */
    &Csm_PrimitiveInfo_Encrypt,    /* primitiveInfo */
    2U,                             /* cryIfKeyId */
    CRYPTO_PROCESSING_SYNC          /* processingType */
};

static const Crypto_JobPrimitiveInfoType Csm_JobPrimitiveInfo_3 =
{
    3U,                             /* callbackId */
    &Csm_PrimitiveInfo_Random,     /* primitiveInfo */
    3U,                             /* cryIfKeyId */
    CRYPTO_PROCESSING_ASYNC         /* processingType */
};

/*=============================================================================
 *  Job Configuration  [SWS_Csm_01074]
 *===========================================================================*/

/**
 * [SWS_Csm_01074] Static configuration of all CsmJob containers.
 *
 * Job 0: Hash (async, queue 0, key 0, priority 1)
 * Job 1: MAC Generate (async, queue 0, key 1, priority 2)
 * Job 2: Encrypt (sync, queue 1, key 2, priority 1)
 * Job 3: Random (async, queue 1, key 3, priority 0)
 */
const Csm_JobCfgType Csm_JobCfg[CSM_JOB_COUNT] =
{
    /* Job 0 – Hash SHA-256 (async) */
    {
        0U,                             /* jobId */
        1U,                             /* jobPriority */
        0U,                             /* queueRef (queue index) */
        0U,                             /* keyRef   (key index) */
        CRYPTO_PROCESSING_ASYNC,        /* processingType */
        NULL_PTR,                       /* callbackFunc */
        &Csm_PrimitiveInfo_Hash,        /* primitiveInfoPtr */
        &Csm_JobPrimitiveInfo_0         /* jobPrimitiveInfoPtr */
    },
    /* Job 1 – MAC Generate CMAC (async) */
    {
        1U,                             /* jobId */
        2U,                             /* jobPriority */
        0U,                             /* queueRef */
        1U,                             /* keyRef */
        CRYPTO_PROCESSING_ASYNC,        /* processingType */
        NULL_PTR,                       /* callbackFunc */
        &Csm_PrimitiveInfo_MacGen,      /* primitiveInfoPtr */
        &Csm_JobPrimitiveInfo_1         /* jobPrimitiveInfoPtr */
    },
    /* Job 2 – AES-CBC Encrypt (sync) */
    {
        2U,                             /* jobId */
        1U,                             /* jobPriority */
        1U,                             /* queueRef */
        2U,                             /* keyRef */
        CRYPTO_PROCESSING_SYNC,         /* processingType */
        NULL_PTR,                       /* callbackFunc */
        &Csm_PrimitiveInfo_Encrypt,     /* primitiveInfoPtr */
        &Csm_JobPrimitiveInfo_2         /* jobPrimitiveInfoPtr */
    },
    /* Job 3 – Random Generate (async) */
    {
        3U,                             /* jobId */
        0U,                             /* jobPriority */
        1U,                             /* queueRef */
        3U,                             /* keyRef */
        CRYPTO_PROCESSING_ASYNC,        /* processingType */
        NULL_PTR,                       /* callbackFunc */
        &Csm_PrimitiveInfo_Random,      /* primitiveInfoPtr */
        &Csm_JobPrimitiveInfo_3         /* jobPrimitiveInfoPtr */
    }
};

/*=============================================================================
 *  Key Configuration  [SWS_Csm_01079]
 *===========================================================================*/

/**
 * [SWS_Csm_01079] Static configuration of all CsmKey containers.
 * Maps each CSM key ID to the corresponding CryIf key ID.
 */
const Csm_KeyCfgType Csm_KeyCfg[CSM_KEY_COUNT] =
{
    { 0U, 0U },    /* csmKeyId 0 -> cryIfKeyId 0 */
    { 1U, 1U },    /* csmKeyId 1 -> cryIfKeyId 1 */
    { 2U, 2U },    /* csmKeyId 2 -> cryIfKeyId 2 */
    { 3U, 3U }     /* csmKeyId 3 -> cryIfKeyId 3 */
};

/*=============================================================================
 *  Queue Configuration  [SWS_Csm_01081]
 *===========================================================================*/

/**
 * [SWS_Csm_01081] Static configuration of all CsmQueue containers.
 * Each queue is bound to a CryIf channel and has a maximum depth.
 */
const Csm_QueueCfgType Csm_QueueCfg[CSM_QUEUE_COUNT] =
{
    { 0U, CSM_QUEUE_MAX_SIZE },    /* channelId 0, depth 8 */
    { 1U, CSM_QUEUE_MAX_SIZE }     /* channelId 1, depth 8 */
};
