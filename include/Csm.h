/**
 * \file    Csm.h
 * \brief   AUTOSAR Crypto Service Manager – Public API Header
 *
 * Contains all public API declarations of the CSM module as specified in
 * AUTOSAR CP R24-11 SWS Crypto Service Manager (Document ID 402).
 *
 * \par     Module
 *          Crypto Service Manager (CSM)
 *
 * \par     Specification Reference
 *          AUTOSAR_CP_SWS_CryptoServiceManager R24-11
 *
 * [SWS_Csm_00001] The CSM shall be able to access the cryptographic
 *                  interface (CRYIF).
 * [SWS_Csm_00506] The CSM module shall use the interfaces of the CRYIF
 *                  with the underlying Crypto Drivers (CRYPTO) to calculate
 *                  the result of a cryptographic service.
 */

#ifndef CSM_H
#define CSM_H

/*=============================================================================
 *  Includes
 *===========================================================================*/
/* [SWS_Csm_00068] Imported types */
#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"
#include "Csm_Cfg.h"

/*=============================================================================
 *  Version Information
 *===========================================================================*/
#define CSM_MODULE_ID               (110U)
#define CSM_VENDOR_ID               (0xFFU) /* Example vendor ID */
#define CSM_INSTANCE_ID             (0x00U)

#define CSM_SW_MAJOR_VERSION        (24U)
#define CSM_SW_MINOR_VERSION        (11U)
#define CSM_SW_PATCH_VERSION        (0U)

#define CSM_AR_RELEASE_MAJOR_VERSION    (4U)
#define CSM_AR_RELEASE_MINOR_VERSION    (8U)
#define CSM_AR_RELEASE_REVISION_VERSION (0U)

/*=============================================================================
 *  Service IDs  (for DET reporting)
 *===========================================================================*/
#define CSM_SID_INIT                            (0x00U)
#define CSM_SID_MAIN_FUNCTION                   (0x01U)
#define CSM_SID_CUSTOM_SERVICE                  (0x13U)
#define CSM_SID_GET_VERSION_INFO                (0x3BU)
#define CSM_SID_HASH                            (0x5DU)
#define CSM_SID_ENCRYPT                         (0x5EU)
#define CSM_SID_DECRYPT                         (0x5FU)
#define CSM_SID_MAC_GENERATE                    (0x60U)
#define CSM_SID_MAC_VERIFY                      (0x61U)
#define CSM_SID_AEAD_ENCRYPT                    (0x62U)
#define CSM_SID_AEAD_DECRYPT                    (0x63U)
#define CSM_SID_SIGNATURE_VERIFY                (0x64U)
#define CSM_SID_KEY_SET_VALID                   (0x67U)
#define CSM_SID_KEY_ELEMENT_GET                 (0x68U)
#define CSM_SID_RANDOM_SEED                     (0x69U)
#define CSM_SID_KEY_GENERATE                    (0x6AU)
#define CSM_SID_KEY_DERIVE                      (0x6BU)
#define CSM_SID_KEY_EXCHANGE_CALC_PUB_VAL       (0x6CU)
#define CSM_SID_KEY_EXCHANGE_CALC_SECRET        (0x6DU)
#define CSM_SID_CANCEL_JOB                      (0x6FU)
#define CSM_SID_CALLBACK_NOTIFICATION           (0x70U)
#define CSM_SID_KEY_ELEMENT_COPY                (0x71U)
#define CSM_SID_RANDOM_GENERATE                 (0x72U)
#define CSM_SID_KEY_COPY                        (0x73U)
#define CSM_SID_SIGNATURE_GENERATE              (0x76U)
#define CSM_SID_KEY_ELEMENT_SET                 (0x78U)
#define CSM_SID_KEY_ELEMENT_COPY_PARTIAL        (0x79U)
#define CSM_SID_JOB_KEY_SET_VALID               (0x7AU)
#define CSM_SID_JOB_RANDOM_SEED                 (0x7BU)
#define CSM_SID_JOB_KEY_GENERATE                (0x7CU)
#define CSM_SID_JOB_KEY_DERIVE                  (0x7DU)
#define CSM_SID_JOB_KEY_EXCHANGE_CALC_PUB_VAL   (0x7EU)
#define CSM_SID_JOB_KEY_EXCHANGE_CALC_SECRET    (0x7FU)
#define CSM_SID_KEY_GET_STATUS                  (0x83U)
#define CSM_SID_JOB_KEY_SET_INVALID             (0x84U)
#define CSM_SID_KEY_SET_INVALID                 (0x85U)
#define CSM_SID_SAVE_CONTEXT_JOB                (0x86U)
#define CSM_SID_RESTORE_CONTEXT_JOB             (0x87U)
#define CSM_SID_CUSTOM_SYNC                     (0x88U)
#define CSM_SID_JOB_KEY_WRAP                    (0x89U)
#define CSM_SID_JOB_KEY_UNWRAP                  (0x8AU)

/*=============================================================================
 *  Development Error Codes  [SWS_Csm_91004]
 *===========================================================================*/

/** [SWS_Csm_91004] API request called with invalid parameter (Nullpointer) */
#define CSM_E_PARAM_POINTER         (0x01U)

/** [SWS_Csm_91004] Csm Configuration ID out of range */
#define CSM_E_PARAM_HANDLE          (0x04U)

/** [SWS_Csm_91004] API request called before initialization of CSM module */
#define CSM_E_UNINIT                (0x05U)

/** [SWS_Csm_91004] Initialization of CSM module failed */
#define CSM_E_INIT_FAILED           (0x07U)

/** [SWS_Csm_91004] API request called with invalid processing mode */
#define CSM_E_PROCESSING_MODE       (0x08U)

/** [SWS_Csm_91004] Mismatch between the called API request and the service
 *  type of the job */
#define CSM_E_SERVICE_TYPE          (0x09U)

/*=============================================================================
 *  Runtime Error Codes  [SWS_Csm_01089]
 *===========================================================================*/

/** [SWS_Csm_01089] Queue overrun */
#define CSM_E_QUEUE_FULL            (0x01U)

/*=============================================================================
 *  Configuration Data Type  [SWS_Csm_01085]
 *===========================================================================*/

/**
 * [SWS_Csm_01085] Configuration data structure of Csm module.
 * The content of the configuration data structure is implementation specific.
 */
typedef struct
{
    uint8 dummy; /**< Placeholder – real content is implementation specific */
} Csm_ConfigType;

/*=============================================================================
 *  Application Callback Type  [SWS_Csm_00971]
 *===========================================================================*/

/**
 * [SWS_Csm_00971] Typedef for the configurable application callback
 * notification function pointer.
 */
typedef void (*Csm_CallbackType)(uint32 jobId, Crypto_ResultType result);

/*=============================================================================
 *  8.3.1  General Interface
 *===========================================================================*/

/**
 * [SWS_Csm_00646] Csm_Init
 * Initializes the CSM module.
 * SID: 0x00
 *
 * \param[in] configPtr  Pointer to a selected configuration structure.
 *                       Shall always be NULL_PTR [SWS_Csm_00186].
 */
extern void Csm_Init(const Csm_ConfigType* configPtr);

/**
 * [SWS_Csm_00705] Csm_GetVersionInfo
 * Returns the version information of this module.
 * SID: 0x3b
 *
 * \param[out] versioninfo  Pointer to version information structure.
 */
extern void Csm_GetVersionInfo(Std_VersionInfoType* versioninfo);

/*=============================================================================
 *  8.3.2  Hash Interface  [SWS_Csm_00980]
 *===========================================================================*/

/**
 * [SWS_Csm_00980] Csm_Hash
 * Uses the given data to perform the hash calculation and stores the hash.
 * SID: 0x5d
 */
extern Std_ReturnType Csm_Hash(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
);

/*=============================================================================
 *  8.3.3  MAC Interface  [SWS_Csm_00982] [SWS_Csm_01050]
 *===========================================================================*/

/**
 * [SWS_Csm_00982] Csm_MacGenerate
 * Uses the given data to perform a MAC generation.
 * SID: 0x60
 */
extern Std_ReturnType Csm_MacGenerate(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* macPtr,
    uint32* macLengthPtr
);

/**
 * [SWS_Csm_01050] Csm_MacVerify
 * Verifies the given MAC.
 * SID: 0x61
 */
extern Std_ReturnType Csm_MacVerify(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* macPtr,
    uint32 macLength,
    Crypto_VerifyResultType* verifyPtr
);

/*=============================================================================
 *  8.3.4  Cipher Interface  [SWS_Csm_00984] [SWS_Csm_00989]
 *===========================================================================*/

/**
 * [SWS_Csm_00984] Csm_Encrypt
 * Encrypts the given data.
 * SID: 0x5e
 */
extern Std_ReturnType Csm_Encrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
);

/**
 * [SWS_Csm_00989] Csm_Decrypt
 * Decrypts the given encrypted data.
 * SID: 0x5f
 */
extern Std_ReturnType Csm_Decrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
);

/*=============================================================================
 *  8.3.5  AEAD Interface  [SWS_Csm_01023] [SWS_Csm_01026]
 *===========================================================================*/

/**
 * [SWS_Csm_01023] Csm_AEADEncrypt
 * Uses the given input data to perform a AEAD encryption.
 * SID: 0x62
 */
extern Std_ReturnType Csm_AEADEncrypt(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* plaintextPtr,
    uint32 plaintextLength,
    const uint8* associatedDataPtr,
    uint32 associatedDataLength,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* tagPtr,
    uint32* tagLengthPtr
);

/**
 * [SWS_Csm_01026] Csm_AEADDecrypt
 * Uses the given data to perform an AEAD decryption.
 * SID: 0x63
 */
extern Std_ReturnType Csm_AEADDecrypt(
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
    Crypto_VerifyResultType* verifyPtr
);

/*=============================================================================
 *  8.3.6  Signature Interface  [SWS_Csm_00992] [SWS_Csm_00996]
 *===========================================================================*/

/**
 * [SWS_Csm_00992] Csm_SignatureGenerate
 * Uses the given data to perform the signature calculation.
 * SID: 0x76
 */
extern Std_ReturnType Csm_SignatureGenerate(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* signaturePtr,
    uint32* signatureLengthPtr
);

/**
 * [SWS_Csm_00996] Csm_SignatureVerify
 * Verifies the given signature.
 * SID: 0x64
 */
extern Std_ReturnType Csm_SignatureVerify(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* signaturePtr,
    uint32 signatureLength,
    Crypto_VerifyResultType* verifyPtr
);

/*=============================================================================
 *  8.3.7  Random Interface  [SWS_Csm_01543]
 *===========================================================================*/

/**
 * [SWS_Csm_01543] Csm_RandomGenerate
 * Generate a random number.
 * SID: 0x72
 *
 * [SWS_Csm_01054] The operation mode shall be set to
 * CRYPTO_OPERATIONMODE_SINGLECALL.
 */
extern Std_ReturnType Csm_RandomGenerate(
    uint32 jobId,
    uint8* resultPtr,
    uint32* resultLengthPtr
);

/*=============================================================================
 *  8.3.8  Key Management Interface
 *===========================================================================*/

/**
 * [SWS_Csm_00957] Csm_KeyElementSet
 * Sets the given key element bytes to the key identified by keyId.
 * SID: 0x78
 * [SWS_Csm_01002] Shall call CryIf_KeyElementSet.
 */
extern Std_ReturnType Csm_KeyElementSet(
    uint32 keyId,
    uint32 keyElementId,
    const uint8* keyElementPtr,
    uint32 keyElementLength
);

/**
 * [SWS_Csm_00958] Csm_KeySetValid
 * Sets the key state of the key identified by keyId to valid.
 * SID: 0x67
 * [SWS_Csm_01003] Shall call CryIf_KeySetValid.
 */
extern Std_ReturnType Csm_KeySetValid(
    uint32 keyId
);

/**
 * [SWS_Csm_91075] Csm_KeySetInvalid
 * Sets the key status to invalid.
 * SID: 0x85
 * [SWS_Csm_91050] Shall call CryIf_KeySetInvalid.
 */
extern Std_ReturnType Csm_KeySetInvalid(
    uint32 keyId
);

/**
 * [SWS_Csm_91047] Csm_KeyGetStatus
 * Returns the key state of the key identified by keyId.
 * SID: 0x83
 * [SWS_Csm_91048] Shall call CryIf_KeyGetStatus.
 */
extern Std_ReturnType Csm_KeyGetStatus(
    uint32 keyId,
    Crypto_KeyStatusType* keyStatusPtr
);

/**
 * [SWS_Csm_00959] Csm_KeyElementGet
 * Retrieves the key element bytes.
 * SID: 0x68
 * [SWS_Csm_01004] Shall call CryIf_KeyElementGet.
 */
extern Std_ReturnType Csm_KeyElementGet(
    uint32 keyId,
    uint32 keyElementId,
    uint8* keyElementPtr,
    uint32* keyElementLengthPtr
);

/**
 * [SWS_Csm_00969] Csm_KeyElementCopy
 * Copies a key element from one key to a target key.
 * SID: 0x71
 * [SWS_Csm_01032] Shall call CryIf_KeyElementCopy.
 */
extern Std_ReturnType Csm_KeyElementCopy(
    uint32 keyId,
    uint32 keyElementId,
    uint32 targetKeyId,
    uint32 targetKeyElementId
);

/**
 * [SWS_Csm_91025] Csm_KeyElementCopyPartial
 * Copies parts of a key element.
 * SID: 0x79
 * [SWS_Csm_91019] Shall call CryIf_KeyElementCopyPartial.
 */
extern Std_ReturnType Csm_KeyElementCopyPartial(
    uint32 keyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetKeyId,
    uint32 targetKeyElementId
);

/**
 * [SWS_Csm_01034] Csm_KeyCopy
 * Copies all key elements from the source key to a target key.
 * SID: 0x73
 * [SWS_Csm_01035] Shall call CryIf_KeyCopy.
 */
extern Std_ReturnType Csm_KeyCopy(
    uint32 keyId,
    uint32 targetKeyId
);

/**
 * [SWS_Csm_01051] Csm_RandomSeed
 * Feeds the key element CRYPTO_KE_RANDOM_SEED with a random seed.
 * SID: 0x69
 * [SWS_Csm_01052] Shall call CryIf_RandomSeed.
 */
extern Std_ReturnType Csm_RandomSeed(
    uint32 keyId,
    const uint8* seedPtr,
    uint32 seedLength
);

/**
 * [SWS_Csm_00955] Csm_KeyGenerate
 * Generates new key material.
 * SID: 0x6a
 * [SWS_Csm_01005] Shall call CryIf_KeyGenerate.
 */
extern Std_ReturnType Csm_KeyGenerate(
    uint32 keyId
);

/**
 * [SWS_Csm_00956] Csm_KeyDerive
 * Derives a new key.
 * SID: 0x6b
 * [SWS_Csm_01018] Shall call CryIf_KeyDerive.
 */
extern Std_ReturnType Csm_KeyDerive(
    uint32 keyId,
    uint32 targetKeyId
);

/**
 * [SWS_Csm_00966] Csm_KeyExchangeCalcPubVal
 * Calculates the public value of the current user for key exchange.
 * SID: 0x6c
 * [SWS_Csm_01020] Shall call CryIf_KeyExchangeCalcPubVal.
 */
extern Std_ReturnType Csm_KeyExchangeCalcPubVal(
    uint32 keyId,
    uint8* publicValuePtr,
    uint32* publicValueLengthPtr
);

/**
 * [SWS_Csm_00967] Csm_KeyExchangeCalcSecret
 * Calculates the shared secret key for the key exchange.
 * SID: 0x6d
 * [SWS_Csm_01006] Shall call CryIf_KeyExchangeCalcSecret.
 */
extern Std_ReturnType Csm_KeyExchangeCalcSecret(
    uint32 keyId,
    const uint8* partnerPublicValuePtr,
    uint32 partnerPublicValueLength
);

/*=============================================================================
 *  8.3.9  Cryptographic Primitives and Schemes (Job-based)
 *===========================================================================*/

/**
 * [SWS_Csm_91027] Csm_JobKeySetValid
 * Stores the key if necessary and sets the key state to valid.
 * SID: 0x7a
 */
extern Std_ReturnType Csm_JobKeySetValid(
    uint32 jobId
);

/**
 * [SWS_Csm_91002] Csm_JobKeySetInvalid
 * Sets the key status to invalid.
 * SID: 0x84
 */
extern Std_ReturnType Csm_JobKeySetInvalid(
    uint32 jobId
);

/**
 * [SWS_Csm_91028] Csm_JobRandomSeed
 * Provides a new seed for the specified key.
 * SID: 0x7b
 */
extern Std_ReturnType Csm_JobRandomSeed(
    uint32 jobId,
    const uint8* seedPtr,
    uint32 seedLength
);

/**
 * [SWS_Csm_91029] Csm_JobKeyGenerate
 * Generates new key material.
 * SID: 0x7c
 */
extern Std_ReturnType Csm_JobKeyGenerate(
    uint32 jobId
);

/**
 * [SWS_Csm_91030] Csm_JobKeyDerive
 * Derives a new key.
 * SID: 0x7d
 */
extern Std_ReturnType Csm_JobKeyDerive(
    uint32 jobId,
    uint32 targetKeyId
);

/**
 * [SWS_Csm_91031] Csm_JobKeyExchangeCalcPubVal
 * Calculates the public value for key exchange.
 * SID: 0x7e
 */
extern Std_ReturnType Csm_JobKeyExchangeCalcPubVal(
    uint32 jobId,
    uint8* publicValuePtr,
    uint32* publicValueLengthPtr
);

/**
 * [SWS_Csm_91032] Csm_JobKeyExchangeCalcSecret
 * Calculates the shared secret key.
 * SID: 0x7f
 */
extern Std_ReturnType Csm_JobKeyExchangeCalcSecret(
    uint32 jobId,
    const uint8* partnerPublicValuePtr,
    uint32 partnerPublicValueLength
);

/**
 * [SWS_Csm_91115] Csm_JobKeyWrap
 * Wraps the plaintext key given by sourceKeyId.
 * SID: 0x89
 */
extern Std_ReturnType Csm_JobKeyWrap(
    uint32 jobId,
    uint32 sourceKeyId,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* authenticatorPtr,
    uint32* authenticatorLengthPtr
);

/**
 * [SWS_Csm_91111] Csm_JobKeyUnwrap
 * Unwraps the wrapped key.
 * SID: 0x8A
 */
extern Std_ReturnType Csm_JobKeyUnwrap(
    uint32 jobId,
    uint32 targetKeyId,
    const uint8* ciphertextPtr,
    uint32 ciphertextLength,
    const uint8* authenticatorPtr,
    uint32 authenticatorLength,
    Crypto_VerifyResultType* verifyPtr
);

/*=============================================================================
 *  8.3.10  Context Save and Restore
 *===========================================================================*/

/**
 * [SWS_Csm_91063] Csm_SaveContextJob
 * Saves the internal context of a crypto operation.
 * SID: 0x86
 * [SWS_Csm_91067] Shall map buffers and call CryIf_ProcessJob with
 *                  CRYPTO_OPERATIONMODE_SAVE_CONTEXT.
 */
extern Std_ReturnType Csm_SaveContextJob(
    uint32 jobId,
    uint8* contextBufferPtr,
    uint32* contextBufferLengthPtr
);

/**
 * [SWS_Csm_91064] Csm_RestoreContextJob
 * Restores the internal context of a crypto operation.
 * SID: 0x87
 * [SWS_Csm_91068] Shall map buffers and call CryIf_ProcessJob with
 *                  CRYPTO_OPERATIONMODE_RESTORE_CONTEXT.
 */
extern Std_ReturnType Csm_RestoreContextJob(
    uint32 jobId,
    const uint8* contextBufferPtr,
    uint32 contextBufferLength
);

/*=============================================================================
 *  8.3.11  Job Cancellation Interface  [SWS_Csm_00968]
 *===========================================================================*/

/**
 * [SWS_Csm_00968] Csm_CancelJob
 * Cancels the job processing from asynchronous or streaming jobs.
 * SID: 0x6f
 * [SWS_Csm_01021] Shall remove the job from its own queue or call
 *                  CryIf_CancelJob.
 */
extern Std_ReturnType Csm_CancelJob(
    uint32 jobId,
    Crypto_OperationModeType mode
);

/*=============================================================================
 *  8.3.12  Custom Interface
 *===========================================================================*/

/**
 * [SWS_Csm_91107] Csm_CustomService
 * Dispatches security related jobs for custom execution.
 * SID: 0x13
 */
extern Std_ReturnType Csm_CustomService(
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
    Crypto_VerifyResultType* verifyPtr
);

/**
 * [SWS_Csm_91108] Csm_CustomSync
 * Requests the execution of a function specified by dispatchId.
 * SID: 0x88
 * [SWS_Csm_91110] Shall call CryIf_CustomSync.
 */
extern Std_ReturnType Csm_CustomSync(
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
    uint32* secondaryOutputLengthPtr
);

/*=============================================================================
 *  8.4  Callback notifications  [SWS_Csm_00970]
 *===========================================================================*/

/**
 * [SWS_Csm_00970] Csm_CallbackNotification
 * Notifies the CSM that a job has finished (called by CryIf).
 * SID: 0x70
 *
 * [SWS_Csm_01044] If the CRYPTO_OPERATIONMODE_FINISH bit is set in
 *    job->jobPrimitiveInputOutput.mode, the Csm_CallbackNotification
 *    shall call the configured callback function.
 */
extern void Csm_CallbackNotification(
    Crypto_JobType* job,
    Crypto_ResultType result
);

/*=============================================================================
 *  8.5  Scheduled functions  [SWS_Csm_00479]
 *===========================================================================*/

/**
 * [SWS_Csm_00479] Csm_MainFunction
 * API to be called cyclically to process the requested jobs.
 * SID: 0x01
 */
extern void Csm_MainFunction(void);

#endif /* CSM_H */
