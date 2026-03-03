/**
 * \file    Csm.c
 * \brief   AUTOSAR Crypto Service Manager – Core Implementation
 *
 * Implements all CSM services as specified in AUTOSAR CP R24-11
 * SWS Crypto Service Manager (Document ID 402).
 *
 * \par     Module
 *          Crypto Service Manager (CSM)
 *
 * \par     Specification Reference
 *          AUTOSAR_CP_SWS_CryptoServiceManager R24-11
 */

/*=============================================================================
 *  Includes
 *===========================================================================*/
#include "Csm.h"
#include "Csm_Cbk.h"
#include "CryIf.h"
#include "SchM_Csm.h"

#if (CSM_DEV_ERROR_DETECT == STD_ON)
#include "Det.h"
#endif

/*=============================================================================
 *  Internal Macros
 *===========================================================================*/

/** Helper to report a DET development error and return a value. */
#if (CSM_DEV_ERROR_DETECT == STD_ON)
#define CSM_DET_REPORT_ERROR(ApiId, ErrorId) \
    (void)Det_ReportError(CSM_MODULE_ID, CSM_INSTANCE_ID, (ApiId), (ErrorId))
#define CSM_DET_REPORT_RUNTIME_ERROR(ApiId, ErrorId) \
    (void)Det_ReportRuntimeError(CSM_MODULE_ID, CSM_INSTANCE_ID, (ApiId), (ErrorId))
#else
#define CSM_DET_REPORT_ERROR(ApiId, ErrorId)
#define CSM_DET_REPORT_RUNTIME_ERROR(ApiId, ErrorId)
#endif

/*=============================================================================
 *  Internal Types
 *===========================================================================*/

/** Internal queue entry. */
typedef struct
{
    Crypto_JobType* jobPtr;     /**< Pointer to the runtime job object */
    uint32          jobCfgIdx;  /**< Index into Csm_JobCfg[] */
    boolean         inUse;      /**< TRUE if slot is occupied */
} Csm_QueueEntryType;

/** Per-queue runtime data. */
typedef struct
{
    Csm_QueueEntryType  entries[CSM_QUEUE_MAX_SIZE];
    uint32              count;          /**< Current number of queued jobs */
    boolean             lockProcessing; /**< [SWS_Csm_00974] key-mgmt lock */
} Csm_QueueRuntimeType;

/*=============================================================================
 *  Internal Variables
 *===========================================================================*/

/** [SWS_Csm_00659] Module initialisation flag. */
static boolean Csm_Initialized = FALSE;

/** Runtime job objects (mutable mirror of the const config). */
static Crypto_JobType Csm_Jobs[CSM_JOB_COUNT];

/** Per-queue runtime data. */
static Csm_QueueRuntimeType Csm_Queues[CSM_QUEUE_COUNT];

/*=============================================================================
 *  Internal Helper – look up job config index by jobId
 *===========================================================================*/

/**
 * \brief  Find the configuration index for a given jobId.
 * \return Index into Csm_JobCfg[] or CSM_JOB_COUNT if not found.
 */
static uint32 Csm_GetJobCfgIndex(uint32 jobId)
{
    uint32 idx;
    for (idx = 0U; idx < CSM_JOB_COUNT; idx++)
    {
        if (Csm_JobCfg[idx].jobId == jobId)
        {
            return idx;
        }
    }
    return CSM_JOB_COUNT; /* not found */
}

/*=============================================================================
 *  Internal Helper – look up key config index by keyId
 *===========================================================================*/

/**
 * \brief  Find the configuration index for a given CSM keyId.
 * \return Index into Csm_KeyCfg[] or CSM_KEY_COUNT if not found.
 */
static uint32 Csm_GetKeyCfgIndex(uint32 keyId)
{
    uint32 idx;
    for (idx = 0U; idx < CSM_KEY_COUNT; idx++)
    {
        if (Csm_KeyCfg[idx].csmKeyId == keyId)
        {
            return idx;
        }
    }
    return CSM_KEY_COUNT; /* not found */
}

/*=============================================================================
 *  Internal Helper – enqueue a job (sorted by priority, descending)
 *===========================================================================*/

/**
 * [SWS_Csm_00023] If an asynchronous job request returns E_OK the job
 *  shall be enqueued.
 * [SWS_Csm_00024] Jobs in the queue shall be sorted by priority.
 *
 * \return E_OK on success, E_NOT_OK if queue is full.
 */
static Std_ReturnType Csm_QueueJob(uint32 queueIdx, uint32 jobCfgIdx)
{
    Csm_QueueRuntimeType* q = &Csm_Queues[queueIdx];
    uint32 i;
    uint32 insertPos;

    if (q->count >= Csm_QueueCfg[queueIdx].queueSize)
    {
        /* [SWS_Csm_01089] Runtime error: queue full */
        CSM_DET_REPORT_RUNTIME_ERROR(CSM_SID_MAIN_FUNCTION, CSM_E_QUEUE_FULL);
        return E_NOT_OK;
    }

    /* Find insertion position – sorted descending by priority */
    insertPos = q->count;
    for (i = 0U; i < q->count; i++)
    {
        if (q->entries[i].inUse == TRUE)
        {
            uint32 existPrio = Csm_JobCfg[q->entries[i].jobCfgIdx].jobPriority;
            uint32 newPrio   = Csm_JobCfg[jobCfgIdx].jobPriority;
            if (newPrio > existPrio)
            {
                insertPos = i;
                break;
            }
        }
    }

    /* Shift entries down */
    if (insertPos < q->count)
    {
        uint32 j;
        for (j = q->count; j > insertPos; j--)
        {
            q->entries[j] = q->entries[j - 1U];
        }
    }

    q->entries[insertPos].jobPtr    = &Csm_Jobs[jobCfgIdx];
    q->entries[insertPos].jobCfgIdx = jobCfgIdx;
    q->entries[insertPos].inUse     = TRUE;
    q->count++;

    return E_OK;
}

/*=============================================================================
 *  Internal Helper – dequeue top job from a queue
 *===========================================================================*/

static void Csm_DequeueJob(uint32 queueIdx, uint32 entryIdx)
{
    Csm_QueueRuntimeType* q = &Csm_Queues[queueIdx];
    uint32 i;

    if (entryIdx < q->count)
    {
        for (i = entryIdx; i < (q->count - 1U); i++)
        {
            q->entries[i] = q->entries[i + 1U];
        }
        q->entries[q->count - 1U].inUse  = FALSE;
        q->entries[q->count - 1U].jobPtr  = NULL_PTR;
        q->count--;
    }
}

/*=============================================================================
 *  Internal Helper – Generic service request handler
 *===========================================================================*/

/**
 * Common logic for all cryptographic service APIs (Hash, MAC, Encrypt, etc.).
 *
 * [SWS_Csm_00017] If the CSM has not been initialized, return E_NOT_OK
 *   and report CSM_E_UNINIT.
 * [SWS_Csm_91015] If jobId is out of range, report CSM_E_PARAM_HANDLE.
 * [SWS_Csm_00485] If the service type of the called API does not match
 *   the configured service type, report CSM_E_SERVICE_TYPE.
 * [SWS_Csm_01049] If processing type is synchronous, call
 *   CryIf_ProcessJob directly and return the result.
 * [SWS_Csm_00023] If processing type is asynchronous, queue the job
 *   and return E_OK.
 */
static Std_ReturnType Csm_ProcessServiceRequest(
    uint8 apiId,
    uint32 jobId,
    Crypto_ServiceInfoType expectedService)
{
    uint32 jobCfgIdx;
    uint32 queueIdx;
    uint32 channelId;
    Std_ReturnType retVal;

    /* [SWS_Csm_00017] Check initialisation */
    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(apiId, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    /* [SWS_Csm_91015] Validate jobId */
    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(apiId, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_00485] Validate service type */
    if (Csm_JobCfg[jobCfgIdx].primitiveInfoPtr->service != expectedService)
    {
        CSM_DET_REPORT_ERROR(apiId, CSM_E_SERVICE_TYPE);
        return E_NOT_OK;
    }

    queueIdx  = Csm_JobCfg[jobCfgIdx].queueRef;
    channelId = Csm_QueueCfg[queueIdx].channelId;

    /* [SWS_Csm_01049] Synchronous processing */
    if (Csm_JobCfg[jobCfgIdx].processingType == CRYPTO_PROCESSING_SYNC)
    {
        SchM_Enter_Csm_CSM_EXCLUSIVE_AREA_0();

        retVal = CryIf_ProcessJob(channelId, &Csm_Jobs[jobCfgIdx]);

        /* [SWS_Csm_01044] If FINISH bit set, call callback */
        if ((retVal == E_OK) &&
            ((Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode &
              CRYPTO_OPERATIONMODE_FINISH) != 0U))
        {
            if (Csm_JobCfg[jobCfgIdx].callbackFunc != NULL_PTR)
            {
                Csm_JobCfg[jobCfgIdx].callbackFunc(jobId, retVal);
            }
            Csm_Jobs[jobCfgIdx].jobState = CRYPTO_JOBSTATE_IDLE;
        }

        SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();
        return retVal;
    }

    /* [SWS_Csm_00023] Asynchronous processing – enqueue */
    SchM_Enter_Csm_CSM_EXCLUSIVE_AREA_0();
    retVal = Csm_QueueJob(queueIdx, jobCfgIdx);
    SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();

    return retVal;
}

/*=============================================================================
 *  8.3.1  Csm_Init  [SWS_Csm_00646]
 *===========================================================================*/

/**
 * [SWS_Csm_00646] Csm_Init
 *
 * [SWS_Csm_00186] The Csm_Init request shall NOT trigger the
 *                  initialization of the underlying CRYIF.
 * [SWS_Csm_00659] After initialization, the CSM module shall be in an
 *                  idle state and ready to accept service requests.
 * [SWS_Csm_00658] All internal job states shall be set to
 *                  CRYPTO_JOBSTATE_IDLE.
 * [SWS_Csm_00487] All queues shall be emptied.
 */
void Csm_Init(const Csm_ConfigType* configPtr)
{
    uint32 i;
    uint32 j;

    (void)configPtr; /* [SWS_Csm_00186] configPtr not used */

    /* [SWS_Csm_00658] Reset all jobs to idle */
    for (i = 0U; i < CSM_JOB_COUNT; i++)
    {
        Csm_Jobs[i].jobId                         = Csm_JobCfg[i].jobId;
        Csm_Jobs[i].jobState                       = CRYPTO_JOBSTATE_IDLE;
        Csm_Jobs[i].jobPrimitiveInfo               = Csm_JobCfg[i].jobPrimitiveInfoPtr;
        Csm_Jobs[i].jobRedirectionInfoRef          = NULL_PTR;
        Csm_Jobs[i].cryptoKeyId                    = 0U;
        Csm_Jobs[i].targetCryptoKeyId              = 0U;
        Csm_Jobs[i].jobPriority                    = Csm_JobCfg[i].jobPriority;
        Csm_Jobs[i].jobPrimitiveInputOutput.inputPtr           = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.inputLength        = 0U;
        Csm_Jobs[i].jobPrimitiveInputOutput.secondaryInputPtr  = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.secondaryInputLength = 0U;
        Csm_Jobs[i].jobPrimitiveInputOutput.tertiaryInputPtr   = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.tertiaryInputLength = 0U;
        Csm_Jobs[i].jobPrimitiveInputOutput.outputPtr          = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.outputLengthPtr    = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.secondaryOutputPtr = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.secondaryOutputLengthPtr = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.verifyPtr          = NULL_PTR;
        Csm_Jobs[i].jobPrimitiveInputOutput.mode               = 0U;
        Csm_Jobs[i].jobPrimitiveInputOutput.cryIfKeyId         = 0U;
        Csm_Jobs[i].jobPrimitiveInputOutput.targetCryIfKeyId   = 0U;
    }

    /* [SWS_Csm_00487] Reset all queues */
    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].count          = 0U;
        Csm_Queues[i].lockProcessing = FALSE;
        for (j = 0U; j < CSM_QUEUE_MAX_SIZE; j++)
        {
            Csm_Queues[i].entries[j].jobPtr    = NULL_PTR;
            Csm_Queues[i].entries[j].jobCfgIdx = 0U;
            Csm_Queues[i].entries[j].inUse     = FALSE;
        }
    }

    /* [SWS_Csm_00659] Module is now initialised */
    Csm_Initialized = TRUE;
}

/*=============================================================================
 *  8.3.1  Csm_GetVersionInfo  [SWS_Csm_00705]
 *===========================================================================*/

/**
 * [SWS_Csm_00705] Csm_GetVersionInfo
 * [SWS_Csm_00706] If versioninfo is NULL, report CSM_E_PARAM_POINTER.
 */
void Csm_GetVersionInfo(Std_VersionInfoType* versioninfo)
{
#if (CSM_VERSION_INFO_API == STD_ON)
    /* [SWS_Csm_00706] Null pointer check */
    if (versioninfo == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_GET_VERSION_INFO, CSM_E_PARAM_POINTER);
        return;
    }

    versioninfo->vendorID         = CSM_VENDOR_ID;
    versioninfo->moduleID         = CSM_MODULE_ID;
    versioninfo->sw_major_version = CSM_SW_MAJOR_VERSION;
    versioninfo->sw_minor_version = CSM_SW_MINOR_VERSION;
    versioninfo->sw_patch_version = CSM_SW_PATCH_VERSION;
#else
    (void)versioninfo;
#endif
}

/*=============================================================================
 *  8.3.2  Csm_Hash  [SWS_Csm_00980]
 *===========================================================================*/

/**
 * [SWS_Csm_00980] Csm_Hash
 * [SWS_Csm_00981] Shall set up the job input/output and call
 *   Csm_ProcessServiceRequest.
 */
Std_ReturnType Csm_Hash(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr)
{
    uint32 jobCfgIdx;

    /* [SWS_Csm_00017] Init check */
    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_HASH, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_HASH, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_00981] Map parameters to job I/O */
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr       = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength    = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr      = resultPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode           = mode;

    return Csm_ProcessServiceRequest(CSM_SID_HASH, jobId, CRYPTO_HASH);
}

/*=============================================================================
 *  8.3.3  Csm_MacGenerate  [SWS_Csm_00982]
 *===========================================================================*/

/**
 * [SWS_Csm_00982] Csm_MacGenerate
 * [SWS_Csm_00983] Shall set up the job and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_MacGenerate(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* macPtr,
    uint32* macLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_MAC_GENERATE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_MAC_GENERATE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_00983] Map parameters */
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr        = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength     = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = macPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = macLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = mode;

    return Csm_ProcessServiceRequest(CSM_SID_MAC_GENERATE, jobId, CRYPTO_MACGENERATE);
}

/*=============================================================================
 *  8.3.3  Csm_MacVerify  [SWS_Csm_01050]
 *===========================================================================*/

/**
 * [SWS_Csm_01050] Csm_MacVerify
 */
Std_ReturnType Csm_MacVerify(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* macPtr,
    uint32 macLength,
    Crypto_VerifyResultType* verifyPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_MAC_VERIFY, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_MAC_VERIFY, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr            = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength         = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr   = macPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength = macLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.verifyPtr           = verifyPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                = mode;

    return Csm_ProcessServiceRequest(CSM_SID_MAC_VERIFY, jobId, CRYPTO_MACVERIFY);
}

/*=============================================================================
 *  8.3.4  Csm_Encrypt  [SWS_Csm_00984]
 *===========================================================================*/

/**
 * [SWS_Csm_00984] Csm_Encrypt
 * [SWS_Csm_00985] Shall set up the job and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_Encrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_ENCRYPT, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_ENCRYPT, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr        = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength     = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = resultPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = mode;

    return Csm_ProcessServiceRequest(CSM_SID_ENCRYPT, jobId, CRYPTO_ENCRYPT);
}

/*=============================================================================
 *  8.3.4  Csm_Decrypt  [SWS_Csm_00989]
 *===========================================================================*/

/**
 * [SWS_Csm_00989] Csm_Decrypt
 * [SWS_Csm_00990] Shall set up the job and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_Decrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_DECRYPT, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_DECRYPT, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr        = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength     = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = resultPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = mode;

    return Csm_ProcessServiceRequest(CSM_SID_DECRYPT, jobId, CRYPTO_DECRYPT);
}

/*=============================================================================
 *  8.3.5  Csm_AEADEncrypt  [SWS_Csm_01023]
 *===========================================================================*/

/**
 * [SWS_Csm_01023] Csm_AEADEncrypt
 * [SWS_Csm_01024] Shall map I/O and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_AEADEncrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* plaintextPtr,
    uint32 plaintextLength,
    const uint8* associatedDataPtr,
    uint32 associatedDataLength,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* tagPtr,
    uint32* tagLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_AEAD_ENCRYPT, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_AEAD_ENCRYPT, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr                 = plaintextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength              = plaintextLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr        = associatedDataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength     = associatedDataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr                = ciphertextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr          = ciphertextLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputPtr       = tagPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputLengthPtr = tagLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                     = mode;

    return Csm_ProcessServiceRequest(CSM_SID_AEAD_ENCRYPT, jobId, CRYPTO_AEADENCRYPT);
}

/*=============================================================================
 *  8.3.5  Csm_AEADDecrypt  [SWS_Csm_01026]
 *===========================================================================*/

/**
 * [SWS_Csm_01026] Csm_AEADDecrypt
 * [SWS_Csm_01027] Shall map I/O and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_AEADDecrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* ciphertextPtr,
    uint32 ciphertextLength,
    const uint8* associatedDataPtr,
    uint32 associatedDataLength,
    const uint8* tagPtr,
    uint32 tagLength,
    uint8* plaintextPtr,
    uint32* plaintextLengthPtr,
    Crypto_VerifyResultType* verifyPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_AEAD_DECRYPT, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_AEAD_DECRYPT, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr                 = ciphertextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength              = ciphertextLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr        = associatedDataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength     = associatedDataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.tertiaryInputPtr         = tagPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.tertiaryInputLength      = tagLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr                = plaintextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr          = plaintextLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.verifyPtr                = verifyPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                     = mode;

    return Csm_ProcessServiceRequest(CSM_SID_AEAD_DECRYPT, jobId, CRYPTO_AEADDECRYPT);
}

/*=============================================================================
 *  8.3.6  Csm_SignatureGenerate  [SWS_Csm_00992]
 *===========================================================================*/

/**
 * [SWS_Csm_00992] Csm_SignatureGenerate
 * [SWS_Csm_00993] Shall map I/O and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_SignatureGenerate(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* signaturePtr,
    uint32* signatureLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SIGNATURE_GENERATE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SIGNATURE_GENERATE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr        = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength     = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = signaturePtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = signatureLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = mode;

    return Csm_ProcessServiceRequest(CSM_SID_SIGNATURE_GENERATE, jobId, CRYPTO_SIGNATUREGENERATE);
}

/*=============================================================================
 *  8.3.6  Csm_SignatureVerify  [SWS_Csm_00996]
 *===========================================================================*/

/**
 * [SWS_Csm_00996] Csm_SignatureVerify
 * [SWS_Csm_00997] Shall map I/O and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_SignatureVerify(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* signaturePtr,
    uint32 signatureLength,
    Crypto_VerifyResultType* verifyPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SIGNATURE_VERIFY, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SIGNATURE_VERIFY, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr             = dataPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength          = dataLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr    = signaturePtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength = signatureLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.verifyPtr            = verifyPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                 = mode;

    return Csm_ProcessServiceRequest(CSM_SID_SIGNATURE_VERIFY, jobId, CRYPTO_SIGNATUREVERIFY);
}

/*=============================================================================
 *  8.3.7  Csm_RandomGenerate  [SWS_Csm_01543]
 *===========================================================================*/

/**
 * [SWS_Csm_01543] Csm_RandomGenerate
 * [SWS_Csm_01054] The operation mode shall be set to
 *   CRYPTO_OPERATIONMODE_SINGLECALL.
 */
Std_ReturnType Csm_RandomGenerate(
    uint32 jobId,
    uint8* resultPtr,
    uint32* resultLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RANDOM_GENERATE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RANDOM_GENERATE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_01054] Force SINGLECALL mode */
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = resultPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_RANDOM_GENERATE, jobId, CRYPTO_RANDOMGENERATE);
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyElementSet  [SWS_Csm_00957]
 *===========================================================================*/

/**
 * [SWS_Csm_00957] Csm_KeyElementSet
 * [SWS_Csm_01002] Shall call CryIf_KeyElementSet.
 * [SWS_Csm_00974] Shall disable queue processing until next MainFunction.
 */
Std_ReturnType Csm_KeyElementSet(
    uint32 keyId,
    uint32 keyElementId,
    const uint8* keyElementPtr,
    uint32 keyElementLength)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_SET, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (keyElementPtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_SET, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_SET, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_00974] Lock queue processing */
    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    /* [SWS_Csm_01002] Delegate to CryIf */
    return CryIf_KeyElementSet(
        Csm_KeyCfg[keyCfgIdx].cryIfKeyId,
        keyElementId,
        keyElementPtr,
        keyElementLength
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeySetValid  [SWS_Csm_00958]
 *===========================================================================*/

/**
 * [SWS_Csm_00958] Csm_KeySetValid
 * [SWS_Csm_01003] Shall call CryIf_KeySetValid.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeySetValid(uint32 keyId)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_SET_VALID, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_SET_VALID, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeySetValid(Csm_KeyCfg[keyCfgIdx].cryIfKeyId);
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeySetInvalid  [SWS_Csm_91075]
 *===========================================================================*/

/**
 * [SWS_Csm_91075] Csm_KeySetInvalid
 * [SWS_Csm_91050] Shall call CryIf_KeySetInvalid.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeySetInvalid(uint32 keyId)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_SET_INVALID, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_SET_INVALID, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeySetInvalid(Csm_KeyCfg[keyCfgIdx].cryIfKeyId);
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyGetStatus  [SWS_Csm_91047]
 *===========================================================================*/

/**
 * [SWS_Csm_91047] Csm_KeyGetStatus
 * [SWS_Csm_91048] Shall call CryIf_KeyGetStatus.
 */
Std_ReturnType Csm_KeyGetStatus(
    uint32 keyId,
    Crypto_KeyStatusType* keyStatusPtr)
{
    uint32 keyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_GET_STATUS, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (keyStatusPtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_GET_STATUS, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_GET_STATUS, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    return CryIf_KeyGetStatus(Csm_KeyCfg[keyCfgIdx].cryIfKeyId, keyStatusPtr);
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyElementGet  [SWS_Csm_00959]
 *===========================================================================*/

/**
 * [SWS_Csm_00959] Csm_KeyElementGet
 * [SWS_Csm_01004] Shall call CryIf_KeyElementGet.
 */
Std_ReturnType Csm_KeyElementGet(
    uint32 keyId,
    uint32 keyElementId,
    uint8* keyElementPtr,
    uint32* keyElementLengthPtr)
{
    uint32 keyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_GET, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if ((keyElementPtr == NULL_PTR) || (keyElementLengthPtr == NULL_PTR))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_GET, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_GET, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    return CryIf_KeyElementGet(
        Csm_KeyCfg[keyCfgIdx].cryIfKeyId,
        keyElementId,
        keyElementPtr,
        keyElementLengthPtr
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyElementCopy  [SWS_Csm_00969]
 *===========================================================================*/

/**
 * [SWS_Csm_00969] Csm_KeyElementCopy
 * [SWS_Csm_01032] Shall call CryIf_KeyElementCopy.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyElementCopy(
    uint32 keyId,
    uint32 keyElementId,
    uint32 targetKeyId,
    uint32 targetKeyElementId)
{
    uint32 srcIdx;
    uint32 tgtIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_COPY, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    srcIdx = Csm_GetKeyCfgIndex(keyId);
    tgtIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if ((srcIdx >= CSM_KEY_COUNT) || (tgtIdx >= CSM_KEY_COUNT))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_COPY, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyElementCopy(
        Csm_KeyCfg[srcIdx].cryIfKeyId,
        keyElementId,
        Csm_KeyCfg[tgtIdx].cryIfKeyId,
        targetKeyElementId
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyElementCopyPartial  [SWS_Csm_91025]
 *===========================================================================*/

/**
 * [SWS_Csm_91025] Csm_KeyElementCopyPartial
 * [SWS_Csm_91019] Shall call CryIf_KeyElementCopyPartial.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyElementCopyPartial(
    uint32 keyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetKeyId,
    uint32 targetKeyElementId)
{
    uint32 srcIdx;
    uint32 tgtIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_COPY_PARTIAL, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    srcIdx = Csm_GetKeyCfgIndex(keyId);
    tgtIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if ((srcIdx >= CSM_KEY_COUNT) || (tgtIdx >= CSM_KEY_COUNT))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_ELEMENT_COPY_PARTIAL, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyElementCopyPartial(
        Csm_KeyCfg[srcIdx].cryIfKeyId,
        keyElementId,
        keyElementSourceOffset,
        keyElementTargetOffset,
        keyElementCopyLength,
        Csm_KeyCfg[tgtIdx].cryIfKeyId,
        targetKeyElementId
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyCopy  [SWS_Csm_01034]
 *===========================================================================*/

/**
 * [SWS_Csm_01034] Csm_KeyCopy
 * [SWS_Csm_01035] Shall call CryIf_KeyCopy.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyCopy(
    uint32 keyId,
    uint32 targetKeyId)
{
    uint32 srcIdx;
    uint32 tgtIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_COPY, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    srcIdx = Csm_GetKeyCfgIndex(keyId);
    tgtIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if ((srcIdx >= CSM_KEY_COUNT) || (tgtIdx >= CSM_KEY_COUNT))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_COPY, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyCopy(
        Csm_KeyCfg[srcIdx].cryIfKeyId,
        Csm_KeyCfg[tgtIdx].cryIfKeyId
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_RandomSeed  [SWS_Csm_01051]
 *===========================================================================*/

/**
 * [SWS_Csm_01051] Csm_RandomSeed
 * [SWS_Csm_01052] Shall call CryIf_RandomSeed.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_RandomSeed(
    uint32 keyId,
    const uint8* seedPtr,
    uint32 seedLength)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RANDOM_SEED, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (seedPtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RANDOM_SEED, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RANDOM_SEED, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_RandomSeed(
        Csm_KeyCfg[keyCfgIdx].cryIfKeyId,
        seedPtr,
        seedLength
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyGenerate  [SWS_Csm_00955]
 *===========================================================================*/

/**
 * [SWS_Csm_00955] Csm_KeyGenerate
 * [SWS_Csm_01005] Shall call CryIf_KeyGenerate.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyGenerate(uint32 keyId)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_GENERATE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_GENERATE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyGenerate(Csm_KeyCfg[keyCfgIdx].cryIfKeyId);
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyDerive  [SWS_Csm_00956]
 *===========================================================================*/

/**
 * [SWS_Csm_00956] Csm_KeyDerive
 * [SWS_Csm_01018] Shall call CryIf_KeyDerive.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyDerive(
    uint32 keyId,
    uint32 targetKeyId)
{
    uint32 srcIdx;
    uint32 tgtIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_DERIVE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    srcIdx = Csm_GetKeyCfgIndex(keyId);
    tgtIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if ((srcIdx >= CSM_KEY_COUNT) || (tgtIdx >= CSM_KEY_COUNT))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_DERIVE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyDerive(
        Csm_KeyCfg[srcIdx].cryIfKeyId,
        Csm_KeyCfg[tgtIdx].cryIfKeyId
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyExchangeCalcPubVal  [SWS_Csm_00966]
 *===========================================================================*/

/**
 * [SWS_Csm_00966] Csm_KeyExchangeCalcPubVal
 * [SWS_Csm_01020] Shall call CryIf_KeyExchangeCalcPubVal.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyExchangeCalcPubVal(
    uint32 keyId,
    uint8* publicValuePtr,
    uint32* publicValueLengthPtr)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if ((publicValuePtr == NULL_PTR) || (publicValueLengthPtr == NULL_PTR))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyExchangeCalcPubVal(
        Csm_KeyCfg[keyCfgIdx].cryIfKeyId,
        publicValuePtr,
        publicValueLengthPtr
    );
}

/*=============================================================================
 *  8.3.8  Key Management – Csm_KeyExchangeCalcSecret  [SWS_Csm_00967]
 *===========================================================================*/

/**
 * [SWS_Csm_00967] Csm_KeyExchangeCalcSecret
 * [SWS_Csm_01006] Shall call CryIf_KeyExchangeCalcSecret.
 * [SWS_Csm_00974] Shall disable queue processing.
 */
Std_ReturnType Csm_KeyExchangeCalcSecret(
    uint32 keyId,
    const uint8* partnerPublicValuePtr,
    uint32 partnerPublicValueLength)
{
    uint32 keyCfgIdx;
    uint32 i;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_SECRET, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (partnerPublicValuePtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_SECRET, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    keyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    if (keyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_KEY_EXCHANGE_CALC_SECRET, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    for (i = 0U; i < CSM_QUEUE_COUNT; i++)
    {
        Csm_Queues[i].lockProcessing = TRUE;
    }

    return CryIf_KeyExchangeCalcSecret(
        Csm_KeyCfg[keyCfgIdx].cryIfKeyId,
        partnerPublicValuePtr,
        partnerPublicValueLength
    );
}

/*=============================================================================
 *  8.3.9  Job-based Key Management – Csm_JobKeySetValid [SWS_Csm_91027]
 *===========================================================================*/

/**
 * [SWS_Csm_91027] Csm_JobKeySetValid
 * [SWS_Csm_91034] Shall set the service type to CRYPTO_KEYSETVALID
 *   and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_JobKeySetValid(uint32 jobId)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_SET_VALID, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_SET_VALID, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_SET_VALID, jobId, CRYPTO_KEYSETVALID);
}

/*=============================================================================
 *  8.3.9  Job-based Key Management – Csm_JobKeySetInvalid [SWS_Csm_91002]
 *===========================================================================*/

/**
 * [SWS_Csm_91002] Csm_JobKeySetInvalid
 * [SWS_Csm_91003] Shall set the service type to CRYPTO_KEYSETINVALID
 *   and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_JobKeySetInvalid(uint32 jobId)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_SET_INVALID, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_SET_INVALID, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_SET_INVALID, jobId, CRYPTO_KEYSETINVALID);
}

/*=============================================================================
 *  8.3.9  Job-based Key Management – Csm_JobRandomSeed [SWS_Csm_91028]
 *===========================================================================*/

/**
 * [SWS_Csm_91028] Csm_JobRandomSeed
 * [SWS_Csm_91035] Shall map the seed and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_JobRandomSeed(
    uint32 jobId,
    const uint8* seedPtr,
    uint32 seedLength)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_RANDOM_SEED, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (seedPtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_RANDOM_SEED, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_RANDOM_SEED, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr    = seedPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength = seedLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_RANDOM_SEED, jobId, CRYPTO_RANDOMSEED);
}

/*=============================================================================
 *  8.3.9  Job-based Key Management – Csm_JobKeyGenerate [SWS_Csm_91029]
 *===========================================================================*/

/**
 * [SWS_Csm_91029] Csm_JobKeyGenerate
 * [SWS_Csm_91036] Shall call CryIf_ProcessJob with CRYPTO_KEYGENERATE.
 */
Std_ReturnType Csm_JobKeyGenerate(uint32 jobId)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_GENERATE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_GENERATE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_GENERATE, jobId, CRYPTO_KEYGENERATE);
}

/*=============================================================================
 *  8.3.9  Job-based Key Management – Csm_JobKeyDerive [SWS_Csm_91030]
 *===========================================================================*/

/**
 * [SWS_Csm_91030] Csm_JobKeyDerive
 * [SWS_Csm_91037] Shall call CryIf_ProcessJob with CRYPTO_KEYDERIVE.
 */
Std_ReturnType Csm_JobKeyDerive(
    uint32 jobId,
    uint32 targetKeyId)
{
    uint32 jobCfgIdx;
    uint32 tgtKeyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_DERIVE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_DERIVE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    tgtKeyCfgIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if (tgtKeyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_DERIVE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].targetCryptoKeyId = targetKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.targetCryIfKeyId =
        Csm_KeyCfg[tgtKeyCfgIdx].cryIfKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_DERIVE, jobId, CRYPTO_KEYDERIVE);
}

/*=============================================================================
 *  8.3.9  Job-based – Csm_JobKeyExchangeCalcPubVal [SWS_Csm_91031]
 *===========================================================================*/

/**
 * [SWS_Csm_91031] Csm_JobKeyExchangeCalcPubVal
 * [SWS_Csm_91038] Shall map output and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_JobKeyExchangeCalcPubVal(
    uint32 jobId,
    uint8* publicValuePtr,
    uint32* publicValueLengthPtr)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if ((publicValuePtr == NULL_PTR) || (publicValueLengthPtr == NULL_PTR))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_PUB_VAL, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = publicValuePtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = publicValueLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_EXCHANGE_CALC_PUB_VAL, jobId, CRYPTO_KEYEXCHANGECALCPUBVAL);
}

/*=============================================================================
 *  8.3.9  Job-based – Csm_JobKeyExchangeCalcSecret [SWS_Csm_91032]
 *===========================================================================*/

/**
 * [SWS_Csm_91032] Csm_JobKeyExchangeCalcSecret
 * [SWS_Csm_91039] Shall map partner public value and call CryIf_ProcessJob.
 */
Std_ReturnType Csm_JobKeyExchangeCalcSecret(
    uint32 jobId,
    const uint8* partnerPublicValuePtr,
    uint32 partnerPublicValueLength)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_SECRET, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (partnerPublicValuePtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_SECRET, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_EXCHANGE_CALC_SECRET, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr    = partnerPublicValuePtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength = partnerPublicValueLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_EXCHANGE_CALC_SECRET, jobId, CRYPTO_KEYEXCHANGECALCSECRET);
}

/*=============================================================================
 *  8.3.9  Job-based – Csm_JobKeyWrap [SWS_Csm_91115]
 *===========================================================================*/

/**
 * [SWS_Csm_91115] Csm_JobKeyWrap
 * [SWS_Csm_91113] Shall map I/O and call CryIf_ProcessJob with
 *   CRYPTO_KEYWRAP service.
 */
Std_ReturnType Csm_JobKeyWrap(
    uint32 jobId,
    uint32 sourceKeyId,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* authenticatorPtr,
    uint32* authenticatorLengthPtr)
{
    uint32 jobCfgIdx;
    uint32 srcKeyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_WRAP, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_WRAP, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    srcKeyCfgIdx = Csm_GetKeyCfgIndex(sourceKeyId);
    if (srcKeyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_WRAP, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].targetCryptoKeyId = sourceKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.targetCryIfKeyId =
        Csm_KeyCfg[srcKeyCfgIdx].cryIfKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr                = ciphertextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr          = ciphertextLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputPtr       = authenticatorPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputLengthPtr = authenticatorLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                     = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_WRAP, jobId, CRYPTO_KEYWRAP);
}

/*=============================================================================
 *  8.3.9  Job-based – Csm_JobKeyUnwrap [SWS_Csm_91111]
 *===========================================================================*/

/**
 * [SWS_Csm_91111] Csm_JobKeyUnwrap
 * [SWS_Csm_91112] Shall map I/O and call CryIf_ProcessJob with
 *   CRYPTO_KEYUNWRAP service.
 */
Std_ReturnType Csm_JobKeyUnwrap(
    uint32 jobId,
    uint32 targetKeyId,
    const uint8* ciphertextPtr,
    uint32 ciphertextLength,
    const uint8* authenticatorPtr,
    uint32 authenticatorLength,
    Crypto_VerifyResultType* verifyPtr)
{
    uint32 jobCfgIdx;
    uint32 tgtKeyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_UNWRAP, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_UNWRAP, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    tgtKeyCfgIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if (tgtKeyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_JOB_KEY_UNWRAP, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].targetCryptoKeyId = targetKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.targetCryIfKeyId =
        Csm_KeyCfg[tgtKeyCfgIdx].cryIfKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr             = ciphertextPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength          = ciphertextLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr    = authenticatorPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength = authenticatorLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.verifyPtr            = verifyPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                 = CRYPTO_OPERATIONMODE_SINGLECALL;

    return Csm_ProcessServiceRequest(CSM_SID_JOB_KEY_UNWRAP, jobId, CRYPTO_KEYUNWRAP);
}

/*=============================================================================
 *  8.3.10  Csm_SaveContextJob  [SWS_Csm_91063]
 *===========================================================================*/

/**
 * [SWS_Csm_91063] Csm_SaveContextJob
 * [SWS_Csm_91067] Shall map the context buffer and call CryIf_ProcessJob
 *   with CRYPTO_OPERATIONMODE_SAVE_CONTEXT.
 */
Std_ReturnType Csm_SaveContextJob(
    uint32 jobId,
    uint8* contextBufferPtr,
    uint32* contextBufferLengthPtr)
{
    uint32 jobCfgIdx;
    uint32 queueIdx;
    uint32 channelId;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SAVE_CONTEXT_JOB, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if ((contextBufferPtr == NULL_PTR) || (contextBufferLengthPtr == NULL_PTR))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SAVE_CONTEXT_JOB, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_SAVE_CONTEXT_JOB, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_91067] Map buffers */
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr       = contextBufferPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr = contextBufferLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode            = CRYPTO_OPERATIONMODE_SAVE_CONTEXT;

    queueIdx  = Csm_JobCfg[jobCfgIdx].queueRef;
    channelId = Csm_QueueCfg[queueIdx].channelId;

    return CryIf_ProcessJob(channelId, &Csm_Jobs[jobCfgIdx]);
}

/*=============================================================================
 *  8.3.10  Csm_RestoreContextJob  [SWS_Csm_91064]
 *===========================================================================*/

/**
 * [SWS_Csm_91064] Csm_RestoreContextJob
 * [SWS_Csm_91068] Shall map the context buffer and call CryIf_ProcessJob
 *   with CRYPTO_OPERATIONMODE_RESTORE_CONTEXT.
 */
Std_ReturnType Csm_RestoreContextJob(
    uint32 jobId,
    const uint8* contextBufferPtr,
    uint32 contextBufferLength)
{
    uint32 jobCfgIdx;
    uint32 queueIdx;
    uint32 channelId;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RESTORE_CONTEXT_JOB, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    if (contextBufferPtr == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RESTORE_CONTEXT_JOB, CSM_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_RESTORE_CONTEXT_JOB, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_91068] Map buffers */
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr    = contextBufferPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength = contextBufferLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode        = CRYPTO_OPERATIONMODE_RESTORE_CONTEXT;

    queueIdx  = Csm_JobCfg[jobCfgIdx].queueRef;
    channelId = Csm_QueueCfg[queueIdx].channelId;

    return CryIf_ProcessJob(channelId, &Csm_Jobs[jobCfgIdx]);
}

/*=============================================================================
 *  8.3.11  Csm_CancelJob  [SWS_Csm_00968]
 *===========================================================================*/

/**
 * [SWS_Csm_00968] Csm_CancelJob
 * [SWS_Csm_01021] If the job is in the queue, remove it.
 *   If the job is currently being processed, call CryIf_CancelJob.
 * [SWS_Csm_01046] The job state shall be set to CRYPTO_JOBSTATE_IDLE.
 */
Std_ReturnType Csm_CancelJob(
    uint32 jobId,
    Crypto_OperationModeType mode)
{
    uint32 jobCfgIdx;
    uint32 queueIdx;
    uint32 channelId;
    uint32 i;
    boolean found = FALSE;

    (void)mode;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CANCEL_JOB, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CANCEL_JOB, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    queueIdx = Csm_JobCfg[jobCfgIdx].queueRef;
    channelId = Csm_QueueCfg[queueIdx].channelId;

    SchM_Enter_Csm_CSM_EXCLUSIVE_AREA_0();

    /* [SWS_Csm_01021] Try to remove from queue first */
    for (i = 0U; i < Csm_Queues[queueIdx].count; i++)
    {
        if ((Csm_Queues[queueIdx].entries[i].inUse == TRUE) &&
            (Csm_Queues[queueIdx].entries[i].jobCfgIdx == jobCfgIdx))
        {
            Csm_DequeueJob(queueIdx, i);
            found = TRUE;
            break;
        }
    }

    SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();

    /* [SWS_Csm_01046] Set to idle */
    Csm_Jobs[jobCfgIdx].jobState = CRYPTO_JOBSTATE_IDLE;

    if (found == FALSE)
    {
        /* Job was not queued – it might be in processing, cancel via CryIf */
        return CryIf_CancelJob(channelId, &Csm_Jobs[jobCfgIdx]);
    }

    return E_OK;
}

/*=============================================================================
 *  8.3.12  Csm_CustomService  [SWS_Csm_91107]
 *===========================================================================*/

/**
 * [SWS_Csm_91107] Csm_CustomService
 * [SWS_Csm_91109] Shall map all I/O parameters and call CryIf_ProcessJob
 *   with CRYPTO_CUSTOM_SERVICE.
 */
Std_ReturnType Csm_CustomService(
    uint32 jobId,
    Crypto_OperationModeType mode,
    uint32 targetKeyId,
    const uint8* inputPtr,
    uint32 inputLength,
    const uint8* secondaryInputPtr,
    uint32 secondaryInputLength,
    const uint8* tertiaryInputPtr,
    uint32 tertiaryInputLength,
    uint8* outputPtr,
    uint32* outputLengthPtr,
    uint8* secondaryOutputPtr,
    uint32* secondaryOutputLengthPtr,
    Crypto_VerifyResultType* verifyPtr)
{
    uint32 jobCfgIdx;
    uint32 tgtKeyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CUSTOM_SERVICE, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CUSTOM_SERVICE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    tgtKeyCfgIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if (tgtKeyCfgIdx >= CSM_KEY_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CUSTOM_SERVICE, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    Csm_Jobs[jobCfgIdx].targetCryptoKeyId = targetKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.targetCryIfKeyId         = Csm_KeyCfg[tgtKeyCfgIdx].cryIfKeyId;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputPtr                 = inputPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.inputLength              = inputLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputPtr        = secondaryInputPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryInputLength     = secondaryInputLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.tertiaryInputPtr         = tertiaryInputPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.tertiaryInputLength      = tertiaryInputLength;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputPtr                = outputPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.outputLengthPtr          = outputLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputPtr       = secondaryOutputPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.secondaryOutputLengthPtr = secondaryOutputLengthPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.verifyPtr                = verifyPtr;
    Csm_Jobs[jobCfgIdx].jobPrimitiveInputOutput.mode                     = mode;

    return Csm_ProcessServiceRequest(CSM_SID_CUSTOM_SERVICE, jobId, CRYPTO_CUSTOM_SERVICE);
}

/*=============================================================================
 *  8.3.12  Csm_CustomSync  [SWS_Csm_91108]
 *===========================================================================*/

/**
 * [SWS_Csm_91108] Csm_CustomSync
 * [SWS_Csm_91110] Shall call CryIf_CustomSync directly.
 */
Std_ReturnType Csm_CustomSync(
    uint32 dispatchId,
    uint32 keyId,
    uint32 keyElementId,
    uint32 targetKeyId,
    uint32 targetKeyElementId,
    const uint8* inputPtr,
    uint32 inputLength,
    uint8* outputPtr,
    uint32* outputLengthPtr,
    uint8* secondaryOutputPtr,
    uint32* secondaryOutputLengthPtr)
{
    uint32 srcKeyCfgIdx;
    uint32 tgtKeyCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CUSTOM_SYNC, CSM_E_UNINIT);
        return E_NOT_OK;
    }

    srcKeyCfgIdx = Csm_GetKeyCfgIndex(keyId);
    tgtKeyCfgIdx = Csm_GetKeyCfgIndex(targetKeyId);
    if ((srcKeyCfgIdx >= CSM_KEY_COUNT) || (tgtKeyCfgIdx >= CSM_KEY_COUNT))
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CUSTOM_SYNC, CSM_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* [SWS_Csm_91110] Delegate to CryIf_CustomSync */
    return CryIf_CustomSync(
        dispatchId,
        Csm_KeyCfg[srcKeyCfgIdx].cryIfKeyId,
        keyElementId,
        Csm_KeyCfg[tgtKeyCfgIdx].cryIfKeyId,
        targetKeyElementId,
        inputPtr,
        inputLength,
        outputPtr,
        outputLengthPtr,
        secondaryOutputPtr,
        secondaryOutputLengthPtr
    );
}

/*=============================================================================
 *  8.4  Csm_CallbackNotification  [SWS_Csm_00970]
 *===========================================================================*/

/**
 * [SWS_Csm_00970] Csm_CallbackNotification
 * Called by CryIf when an asynchronous job finishes.
 *
 * [SWS_Csm_01044] If the CRYPTO_OPERATIONMODE_FINISH bit is set in
 *   job->jobPrimitiveInputOutput.mode, the configured callback function
 *   shall be called and the job state set to CRYPTO_JOBSTATE_IDLE.
 * [SWS_Csm_01045] If the result is not E_OK and FINISH bit is set,
 *   the job state shall be set to CRYPTO_JOBSTATE_IDLE.
 */
void Csm_CallbackNotification(
    Crypto_JobType* job,
    Crypto_ResultType result)
{
    uint32 jobCfgIdx;

    if (Csm_Initialized == FALSE)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CALLBACK_NOTIFICATION, CSM_E_UNINIT);
        return;
    }

    if (job == NULL_PTR)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CALLBACK_NOTIFICATION, CSM_E_PARAM_POINTER);
        return;
    }

    jobCfgIdx = Csm_GetJobCfgIndex(job->jobId);
    if (jobCfgIdx >= CSM_JOB_COUNT)
    {
        CSM_DET_REPORT_ERROR(CSM_SID_CALLBACK_NOTIFICATION, CSM_E_PARAM_HANDLE);
        return;
    }

    /* [SWS_Csm_01044] / [SWS_Csm_01045] Check FINISH bit */
    if ((job->jobPrimitiveInputOutput.mode & CRYPTO_OPERATIONMODE_FINISH) != 0U)
    {
        /* Invoke application callback if configured */
        if (Csm_JobCfg[jobCfgIdx].callbackFunc != NULL_PTR)
        {
            Csm_JobCfg[jobCfgIdx].callbackFunc(job->jobId, result);
        }

        /* Reset job state to idle */
        job->jobState = CRYPTO_JOBSTATE_IDLE;
    }

    /* If error but not FINISH, also reset to idle [SWS_Csm_01045] */
    if (result != E_OK)
    {
        job->jobState = CRYPTO_JOBSTATE_IDLE;
    }
}

/*=============================================================================
 *  8.5  Csm_MainFunction  [SWS_Csm_00479]
 *===========================================================================*/

/**
 * [SWS_Csm_00479] Csm_MainFunction
 * Called cyclically to process queued asynchronous jobs.
 *
 * [SWS_Csm_00486] For each queue, if the queue is not locked and there
 *   is at least one entry, dequeue the highest-priority job and call
 *   CryIf_ProcessJob.
 * [SWS_Csm_00974] The lock flag is cleared at the start of each
 *   MainFunction cycle.
 * [SWS_Csm_00036] If CryIf_ProcessJob returns CRYPTO_E_BUSY, the
 *   job shall be re-queued.
 */
void Csm_MainFunction(void)
{
    uint32 q;
    uint32 channelId;
    Std_ReturnType retVal;

    if (Csm_Initialized == FALSE)
    {
        return;
    }

    for (q = 0U; q < CSM_QUEUE_COUNT; q++)
    {
        /* [SWS_Csm_00974] Clear the key-management processing lock */
        Csm_Queues[q].lockProcessing = FALSE;

        /* Process the highest-priority job in this queue */
        while (Csm_Queues[q].count > 0U)
        {
            Csm_QueueEntryType* entry;
            uint32 jobCfgIdx;

            SchM_Enter_Csm_CSM_EXCLUSIVE_AREA_0();
            entry = &Csm_Queues[q].entries[0];

            if (entry->inUse == FALSE)
            {
                SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();
                break;
            }

            /* If locked by key management, do not process */
            if (Csm_Queues[q].lockProcessing == TRUE)
            {
                SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();
                break;
            }

            jobCfgIdx = entry->jobCfgIdx;
            channelId = Csm_QueueCfg[q].channelId;
            SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();

            /* [SWS_Csm_00486] Dispatch to CryIf */
            retVal = CryIf_ProcessJob(channelId, &Csm_Jobs[jobCfgIdx]);

            if (retVal == CRYPTO_E_BUSY)
            {
                /* [SWS_Csm_00036] Job stays in queue – try again next cycle */
                break;
            }

            /* Remove from queue */
            SchM_Enter_Csm_CSM_EXCLUSIVE_AREA_0();
            Csm_DequeueJob(q, 0U);
            SchM_Exit_Csm_CSM_EXCLUSIVE_AREA_0();

            /* On failure, reset job state and notify */
            if (retVal != E_OK)
            {
                Csm_Jobs[jobCfgIdx].jobState = CRYPTO_JOBSTATE_IDLE;

                if (Csm_JobCfg[jobCfgIdx].callbackFunc != NULL_PTR)
                {
                    Csm_JobCfg[jobCfgIdx].callbackFunc(
                        Csm_JobCfg[jobCfgIdx].jobId, retVal);
                }
                break;
            }

            /* Only process one job per queue per MainFunction cycle
             * to avoid starvation. */
            break;
        }
    }
}
