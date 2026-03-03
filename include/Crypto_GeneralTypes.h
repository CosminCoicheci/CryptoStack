/**
 * \file    Crypto_GeneralTypes.h
 * \brief   AUTOSAR Crypto General Types
 *
 * Contains all type definitions shared across the AUTOSAR Crypto Stack
 * (CSM, CryIf, Crypto Driver) as specified in the AUTOSAR CP R24-11
 * Crypto Service Manager SWS (Document ID 402).
 *
 * \par     References
 *          AUTOSAR_CP_SWS_CryptoServiceManager R24-11
 */

#ifndef CRYPTO_GENERAL_TYPES_H
#define CRYPTO_GENERAL_TYPES_H

/*=============================================================================
 *  Includes
 *===========================================================================*/
#include "Std_Types.h"

/*=============================================================================
 *  Std_ReturnType extensions  [SWS_Csm_91043]
 *===========================================================================*/

/** [SWS_Csm_91043] The service request failed because the service is still busy */
#define CRYPTO_E_BUSY                   ((Std_ReturnType)0x02U)

/** [SWS_Csm_91043] The service request failed because the entropy of the
 *  random number generator is exhausted */
#define CRYPTO_E_ENTROPY_EXHAUSTED      ((Std_ReturnType)0x04U)

/** [SWS_Csm_91043] The service request failed because read access was denied */
#define CRYPTO_E_KEY_READ_FAIL          ((Std_ReturnType)0x06U)

/** [SWS_Csm_91043] The service request failed because the writing access failed */
#define CRYPTO_E_KEY_WRITE_FAIL         ((Std_ReturnType)0x07U)

/** [SWS_Csm_91043] The service request failed because at least one required
 *  key element is not available */
#define CRYPTO_E_KEY_NOT_AVAILABLE      ((Std_ReturnType)0x08U)

/** [SWS_Csm_91043] The service request failed because the key is invalid */
#define CRYPTO_E_KEY_NOT_VALID          ((Std_ReturnType)0x09U)

/** [SWS_Csm_91043] The service request failed because the key size does not match */
#define CRYPTO_E_KEY_SIZE_MISMATCH      ((Std_ReturnType)0x0AU)

/** [SWS_Csm_91043] The service request failed because the Job has been canceled */
#define CRYPTO_E_JOB_CANCELED           ((Std_ReturnType)0x0CU)

/** [SWS_Csm_91043] The service request failed because of uninitialized source
 *  key element */
#define CRYPTO_E_KEY_EMPTY              ((Std_ReturnType)0x0DU)

/** [SWS_Csm_91043] Custom processing failed */
#define CRYPTO_E_CUSTOM_ERROR           ((Std_ReturnType)0x0EU)

/*=============================================================================
 *  Crypto_AlgorithmFamilyType  [SWS_Csm_01047]
 *===========================================================================*/

/** [SWS_Csm_01047] Enumeration of the algorithm family */
typedef uint8 Crypto_AlgorithmFamilyType;

#define CRYPTO_ALGOFAM_NOT_SET                ((Crypto_AlgorithmFamilyType)0x00U)
#define CRYPTO_ALGOFAM_SHA1                   ((Crypto_AlgorithmFamilyType)0x01U)
#define CRYPTO_ALGOFAM_SHA2_224               ((Crypto_AlgorithmFamilyType)0x02U)
#define CRYPTO_ALGOFAM_SHA2_256               ((Crypto_AlgorithmFamilyType)0x03U)
#define CRYPTO_ALGOFAM_SHA2_384               ((Crypto_AlgorithmFamilyType)0x04U)
#define CRYPTO_ALGOFAM_SHA2_512               ((Crypto_AlgorithmFamilyType)0x05U)
#define CRYPTO_ALGOFAM_SHA2_512_224           ((Crypto_AlgorithmFamilyType)0x06U)
#define CRYPTO_ALGOFAM_SHA2_512_256           ((Crypto_AlgorithmFamilyType)0x07U)
#define CRYPTO_ALGOFAM_SHA3_224               ((Crypto_AlgorithmFamilyType)0x08U)
#define CRYPTO_ALGOFAM_SHA3_256               ((Crypto_AlgorithmFamilyType)0x09U)
#define CRYPTO_ALGOFAM_SHA3_384               ((Crypto_AlgorithmFamilyType)0x0AU)
#define CRYPTO_ALGOFAM_SHA3_512               ((Crypto_AlgorithmFamilyType)0x0BU)
#define CRYPTO_ALGOFAM_SHAKE128               ((Crypto_AlgorithmFamilyType)0x0CU)
#define CRYPTO_ALGOFAM_SHAKE256               ((Crypto_AlgorithmFamilyType)0x0DU)
#define CRYPTO_ALGOFAM_RIPEMD160              ((Crypto_AlgorithmFamilyType)0x0EU)
#define CRYPTO_ALGOFAM_BLAKE_1_256            ((Crypto_AlgorithmFamilyType)0x0FU)
#define CRYPTO_ALGOFAM_BLAKE_1_512            ((Crypto_AlgorithmFamilyType)0x10U)
#define CRYPTO_ALGOFAM_BLAKE_2s_256           ((Crypto_AlgorithmFamilyType)0x11U)
#define CRYPTO_ALGOFAM_BLAKE_2s_512           ((Crypto_AlgorithmFamilyType)0x12U)
#define CRYPTO_ALGOFAM_3DES                   ((Crypto_AlgorithmFamilyType)0x13U)
#define CRYPTO_ALGOFAM_AES                    ((Crypto_AlgorithmFamilyType)0x14U)
#define CRYPTO_ALGOFAM_CHACHA                 ((Crypto_AlgorithmFamilyType)0x15U)
#define CRYPTO_ALGOFAM_RSA                    ((Crypto_AlgorithmFamilyType)0x16U)
#define CRYPTO_ALGOFAM_ED25519                ((Crypto_AlgorithmFamilyType)0x17U)
#define CRYPTO_ALGOFAM_BRAINPOOL              ((Crypto_AlgorithmFamilyType)0x18U)
#define CRYPTO_ALGOFAM_ECCNIST                ((Crypto_AlgorithmFamilyType)0x19U)
#define CRYPTO_ALGOFAM_RNG                    ((Crypto_AlgorithmFamilyType)0x1BU)
#define CRYPTO_ALGOFAM_SIPHASH                ((Crypto_AlgorithmFamilyType)0x1CU)
#define CRYPTO_ALGOFAM_ECCANSI                ((Crypto_AlgorithmFamilyType)0x1EU)
#define CRYPTO_ALGOFAM_ECCSEC                 ((Crypto_AlgorithmFamilyType)0x1FU)
#define CRYPTO_ALGOFAM_DRBG                   ((Crypto_AlgorithmFamilyType)0x20U)
#define CRYPTO_ALGOFAM_FIPS186                ((Crypto_AlgorithmFamilyType)0x21U)
#define CRYPTO_ALGOFAM_PADDING_PKCS7          ((Crypto_AlgorithmFamilyType)0x22U)
#define CRYPTO_ALGOFAM_PADDING_ONEWITHZEROS   ((Crypto_AlgorithmFamilyType)0x23U)
#define CRYPTO_ALGOFAM_PBKDF2                 ((Crypto_AlgorithmFamilyType)0x24U)
#define CRYPTO_ALGOFAM_KDFX963                ((Crypto_AlgorithmFamilyType)0x25U)
#define CRYPTO_ALGOFAM_DH                     ((Crypto_AlgorithmFamilyType)0x26U)
#define CRYPTO_ALGOFAM_SM2                    ((Crypto_AlgorithmFamilyType)0x27U)
#define CRYPTO_ALGOFAM_EEA3                   ((Crypto_AlgorithmFamilyType)0x28U)
#define CRYPTO_ALGOFAM_SM3                    ((Crypto_AlgorithmFamilyType)0x29U)
#define CRYPTO_ALGOFAM_EIA3                   ((Crypto_AlgorithmFamilyType)0x2AU)
#define CRYPTO_ALGOFAM_HKDF                   ((Crypto_AlgorithmFamilyType)0x2BU)
#define CRYPTO_ALGOFAM_ECDSA                  ((Crypto_AlgorithmFamilyType)0x2CU)
#define CRYPTO_ALGOFAM_POLY1305               ((Crypto_AlgorithmFamilyType)0x2DU)
#define CRYPTO_ALGOFAM_X25519                 ((Crypto_AlgorithmFamilyType)0x2EU)
#define CRYPTO_ALGOFAM_ECDH                   ((Crypto_AlgorithmFamilyType)0x2FU)
#define CRYPTO_ALGOFAM_CUSTOM                 ((Crypto_AlgorithmFamilyType)0xFFU)

/*=============================================================================
 *  Crypto_AlgorithmModeType  [SWS_Csm_01048]
 *===========================================================================*/

/** [SWS_Csm_01048] Enumeration of the algorithm mode */
typedef uint8 Crypto_AlgorithmModeType;

#define CRYPTO_ALGOMODE_NOT_SET             ((Crypto_AlgorithmModeType)0x00U)
#define CRYPTO_ALGOMODE_ECB                 ((Crypto_AlgorithmModeType)0x01U)
#define CRYPTO_ALGOMODE_CBC                 ((Crypto_AlgorithmModeType)0x02U)
#define CRYPTO_ALGOMODE_CFB                 ((Crypto_AlgorithmModeType)0x03U)
#define CRYPTO_ALGOMODE_OFB                 ((Crypto_AlgorithmModeType)0x04U)
#define CRYPTO_ALGOMODE_CTR                 ((Crypto_AlgorithmModeType)0x05U)
#define CRYPTO_ALGOMODE_GCM                 ((Crypto_AlgorithmModeType)0x06U)
#define CRYPTO_ALGOMODE_XTS                 ((Crypto_AlgorithmModeType)0x07U)
#define CRYPTO_ALGOMODE_RSAES_OAEP          ((Crypto_AlgorithmModeType)0x08U)
#define CRYPTO_ALGOMODE_RSAES_PKCS1_v1_5    ((Crypto_AlgorithmModeType)0x09U)
#define CRYPTO_ALGOMODE_RSASSA_PSS          ((Crypto_AlgorithmModeType)0x0AU)
#define CRYPTO_ALGOMODE_RSASSA_PKCS1_v1_5   ((Crypto_AlgorithmModeType)0x0BU)
#define CRYPTO_ALGOMODE_8ROUNDS             ((Crypto_AlgorithmModeType)0x0CU)
#define CRYPTO_ALGOMODE_12ROUNDS            ((Crypto_AlgorithmModeType)0x0DU)
#define CRYPTO_ALGOMODE_20ROUNDS            ((Crypto_AlgorithmModeType)0x0EU)
#define CRYPTO_ALGOMODE_HMAC                ((Crypto_AlgorithmModeType)0x0FU)
#define CRYPTO_ALGOMODE_CMAC                ((Crypto_AlgorithmModeType)0x10U)
#define CRYPTO_ALGOMODE_GMAC                ((Crypto_AlgorithmModeType)0x11U)
#define CRYPTO_ALGOMODE_CTRDRBG             ((Crypto_AlgorithmModeType)0x12U)
#define CRYPTO_ALGOMODE_SIPHASH_2_4         ((Crypto_AlgorithmModeType)0x13U)
#define CRYPTO_ALGOMODE_SIPHASH_4_8         ((Crypto_AlgorithmModeType)0x14U)
#define CRYPTO_ALGOMODE_PXXXR1              ((Crypto_AlgorithmModeType)0x15U)
#define CRYPTO_ALGOMODE_AESKEYWRAP          ((Crypto_AlgorithmModeType)0x16U)
#define CRYPTO_ALGOMODE_CUSTOM              ((Crypto_AlgorithmModeType)0xFFU)

/*=============================================================================
 *  Crypto_ServiceInfoType  [SWS_Csm_01031]
 *===========================================================================*/

/** [SWS_Csm_01031] Enumeration of the crypto service */
typedef uint8 Crypto_ServiceInfoType;

#define CRYPTO_HASH                     ((Crypto_ServiceInfoType)0x00U)
#define CRYPTO_MACGENERATE              ((Crypto_ServiceInfoType)0x01U)
#define CRYPTO_MACVERIFY                ((Crypto_ServiceInfoType)0x02U)
#define CRYPTO_ENCRYPT                  ((Crypto_ServiceInfoType)0x03U)
#define CRYPTO_DECRYPT                  ((Crypto_ServiceInfoType)0x04U)
#define CRYPTO_AEADENCRYPT              ((Crypto_ServiceInfoType)0x05U)
#define CRYPTO_AEADDECRYPT              ((Crypto_ServiceInfoType)0x06U)
#define CRYPTO_SIGNATUREGENERATE        ((Crypto_ServiceInfoType)0x07U)
#define CRYPTO_SIGNATUREVERIFY          ((Crypto_ServiceInfoType)0x08U)
#define CRYPTO_RANDOMGENERATE           ((Crypto_ServiceInfoType)0x0BU)
#define CRYPTO_RANDOMSEED               ((Crypto_ServiceInfoType)0x0CU)
#define CRYPTO_KEYGENERATE              ((Crypto_ServiceInfoType)0x0DU)
#define CRYPTO_KEYDERIVE                ((Crypto_ServiceInfoType)0x0EU)
#define CRYPTO_KEYEXCHANGECALCPUBVAL    ((Crypto_ServiceInfoType)0x0FU)
#define CRYPTO_KEYEXCHANGECALCSECRET    ((Crypto_ServiceInfoType)0x10U)
#define CRYPTO_KEYSETVALID              ((Crypto_ServiceInfoType)0x13U)
#define CRYPTO_KEYSETINVALID            ((Crypto_ServiceInfoType)0x14U)
#define CRYPTO_KEYWRAP                  ((Crypto_ServiceInfoType)0x15U)
#define CRYPTO_KEYUNWRAP                ((Crypto_ServiceInfoType)0x16U)
#define CRYPTO_CUSTOM_SERVICE           ((Crypto_ServiceInfoType)0x17U)

/*=============================================================================
 *  Crypto_OperationModeType  [SWS_Csm_01039]
 *===========================================================================*/

/** [SWS_Csm_01039] Operation mode flags (bit-field) */
typedef uint8 Crypto_OperationModeType;

#define CRYPTO_OPERATIONMODE_START          ((Crypto_OperationModeType)0x01U)
#define CRYPTO_OPERATIONMODE_UPDATE         ((Crypto_OperationModeType)0x02U)
#define CRYPTO_OPERATIONMODE_FINISH         ((Crypto_OperationModeType)0x04U)

/** Combined convenience modes */
#define CRYPTO_OPERATIONMODE_STREAMSTART    ((Crypto_OperationModeType)0x03U) /* START | UPDATE */
#define CRYPTO_OPERATIONMODE_SINGLECALL     ((Crypto_OperationModeType)0x07U) /* START | UPDATE | FINISH */

/** Context save / restore modes */
#define CRYPTO_OPERATIONMODE_SAVE_CONTEXT    ((Crypto_OperationModeType)0x08U)
#define CRYPTO_OPERATIONMODE_RESTORE_CONTEXT ((Crypto_OperationModeType)0x10U)

/*=============================================================================
 *  Crypto_ProcessingType
 *===========================================================================*/

/** Processing type for a job. */
typedef uint8 Crypto_ProcessingType;

#define CRYPTO_PROCESSING_ASYNC     ((Crypto_ProcessingType)0x00U)
#define CRYPTO_PROCESSING_SYNC      ((Crypto_ProcessingType)0x01U)

/*=============================================================================
 *  Crypto_JobStateType  [SWS_Csm_01028]
 *===========================================================================*/

/** [SWS_Csm_01028] Enumeration of the current job state */
typedef uint8 Crypto_JobStateType;

/** Job is idle (after Csm_Init or when Finish completes) */
#define CRYPTO_JOBSTATE_IDLE    ((Crypto_JobStateType)0x00U)
/** Job is active (Start/Update was issued, waiting for Finish) */
#define CRYPTO_JOBSTATE_ACTIVE  ((Crypto_JobStateType)0x01U)

/*=============================================================================
 *  Crypto_VerifyResultType
 *===========================================================================*/

typedef uint8 Crypto_VerifyResultType;

#define CRYPTO_E_VER_OK         ((Crypto_VerifyResultType)0x00U)
#define CRYPTO_E_VER_NOT_OK     ((Crypto_VerifyResultType)0x01U)

/*=============================================================================
 *  Crypto_KeyStatusType
 *===========================================================================*/

typedef uint8 Crypto_KeyStatusType;

#define CRYPTO_KEYSTATUS_VALID      ((Crypto_KeyStatusType)0x00U)
#define CRYPTO_KEYSTATUS_INVALID    ((Crypto_KeyStatusType)0x01U)

/*=============================================================================
 *  Crypto_ResultType  (callback result)
 *===========================================================================*/

typedef Std_ReturnType Crypto_ResultType;

/*=============================================================================
 *  Crypto_InputOutputRedirectionConfigType  [SWS_Csm_91024]
 *===========================================================================*/

/** [SWS_Csm_91024] Defines which I/O parameters are redirected to a key element */
typedef uint8 Crypto_InputOutputRedirectionConfigType;

#define CRYPTO_REDIRECT_CONFIG_PRIMARY_INPUT      ((Crypto_InputOutputRedirectionConfigType)0x01U)
#define CRYPTO_REDIRECT_CONFIG_SECONDARY_INPUT    ((Crypto_InputOutputRedirectionConfigType)0x02U)
#define CRYPTO_REDIRECT_CONFIG_TERTIARY_INPUT     ((Crypto_InputOutputRedirectionConfigType)0x04U)
#define CRYPTO_REDIRECT_CONFIG_PRIMARY_OUTPUT     ((Crypto_InputOutputRedirectionConfigType)0x10U)
#define CRYPTO_REDIRECT_CONFIG_SECONDARY_OUTPUT   ((Crypto_InputOutputRedirectionConfigType)0x20U)

/*=============================================================================
 *  Crypto_JobRedirectionInfoType
 *===========================================================================*/

/** Redirection info for job I/O to key elements */
typedef struct
{
    Crypto_InputOutputRedirectionConfigType redirectionConfig;
    uint32 inputKeyId;
    uint32 inputKeyElementId;
    uint32 secondaryInputKeyId;
    uint32 secondaryInputKeyElementId;
    uint32 tertiaryInputKeyId;
    uint32 tertiaryInputKeyElementId;
    uint32 outputKeyId;
    uint32 outputKeyElementId;
    uint32 secondaryOutputKeyId;
    uint32 secondaryOutputKeyElementId;
} Crypto_JobRedirectionInfoType;

/*=============================================================================
 *  Crypto_PrimitiveInfoType  [SWS_Csm_91005]
 *===========================================================================*/

/** [SWS_Csm_91005] Crypto primitive configuration (constant) */
typedef struct
{
    uint32                      resultLength;
    Crypto_ServiceInfoType      service;
    Crypto_AlgorithmFamilyType  algorithm;
    Crypto_AlgorithmFamilyType  secondaryAlgorithm;
    Crypto_AlgorithmModeType    mode;
} Crypto_PrimitiveInfoType;

/*=============================================================================
 *  Crypto_JobPrimitiveInfoType  [SWS_Csm_01012]
 *===========================================================================*/

/** [SWS_Csm_01012] Job primitive info (constant per job) */
typedef struct
{
    uint32                          callbackId;
    const Crypto_PrimitiveInfoType* primitiveInfo;
    uint32                          cryIfKeyId;
    Crypto_ProcessingType           processingType;
} Crypto_JobPrimitiveInfoType;

/*=============================================================================
 *  Crypto_JobPrimitiveInputOutputType  [SWS_Csm_01009]
 *===========================================================================*/

/** [SWS_Csm_01009] Input/output structure for a crypto job */
typedef struct
{
    const uint8*                inputPtr;
    uint32                      inputLength;
    const uint8*                secondaryInputPtr;
    uint32                      secondaryInputLength;
    const uint8*                tertiaryInputPtr;
    uint32                      tertiaryInputLength;
    uint8*                      outputPtr;
    uint32*                     outputLengthPtr;
    uint8*                      secondaryOutputPtr;
    uint32*                     secondaryOutputLengthPtr;
    Crypto_VerifyResultType*    verifyPtr;
    Crypto_OperationModeType    mode;
    uint32                      cryIfKeyId;
    uint32                      targetCryIfKeyId;
} Crypto_JobPrimitiveInputOutputType;

/*=============================================================================
 *  Crypto_JobType  [SWS_Csm_01013]
 *===========================================================================*/

/** [SWS_Csm_01013] Main job structure */
typedef struct
{
    uint32                              jobId;
    Crypto_JobStateType                 jobState;
    Crypto_JobPrimitiveInputOutputType  jobPrimitiveInputOutput;
    const Crypto_JobPrimitiveInfoType*  jobPrimitiveInfo;
    Crypto_JobRedirectionInfoType*      jobRedirectionInfoRef;
    uint32                              cryptoKeyId;
    uint32                              targetCryptoKeyId;
    uint32                              jobPriority;
} Crypto_JobType;

/*=============================================================================
 *  Key Element ID definitions  [SWS_Csm_01022]
 *===========================================================================*/

/** [SWS_Csm_01022] Key element indices for MAC */
#define CRYPTO_KE_MAC_KEY                       (1U)
#define CRYPTO_KE_MAC_PROOF                     (2U)

/** [SWS_Csm_01022] Key element indices for Signature */
#define CRYPTO_KE_SIGNATURE_KEY                 (1U)
#define CRYPTO_KE_SIGNATURE_CURVETYPE           (29U)

/** [SWS_Csm_01022] Key element indices for Random */
#define CRYPTO_KE_RANDOM_SEED_STATE             (3U)
#define CRYPTO_KE_RANDOM_ALGORITHM              (4U)

/** [SWS_Csm_01022] Key element indices for Cipher/AEAD */
#define CRYPTO_KE_CIPHER_KEY                    (1U)
#define CRYPTO_KE_CIPHER_PROOF                  (2U)
#define CRYPTO_KE_CIPHER_IV                     (5U)
#define CRYPTO_KE_CIPHER_2NDKEY                 (7U)

/** [SWS_Csm_01022] Key element indices for Key Exchange */
#define CRYPTO_KE_KEYEXCHANGE_BASE              (8U)
#define CRYPTO_KE_KEYEXCHANGE_PRIVKEY           (9U)
#define CRYPTO_KE_KEYEXCHANGE_OWNPUBKEY         (10U)
#define CRYPTO_KE_KEYEXCHANGE_SHAREDVALUE       (1U)
#define CRYPTO_KE_KEYEXCHANGE_ALGORITHM         (12U)
#define CRYPTO_KE_KEYEXCHANGE_CURVETYPE         (29U)

/** [SWS_Csm_01022] Key element indices for Key Derivation */
#define CRYPTO_KE_KEYDERIVATION_PASSWORD        (1U)
#define CRYPTO_KE_KEYDERIVATION_SALT            (13U)
#define CRYPTO_KE_KEYDERIVATION_ITERATIONS      (14U)
#define CRYPTO_KE_KEYDERIVATION_ALGORITHM       (15U)
#define CRYPTO_KE_KEYDERIVATION_CURVETYPE       (29U)

/** [SWS_Csm_01022] Key element indices for Key Generate */
#define CRYPTO_KE_KEYGENERATE_KEY               (1U)
#define CRYPTO_KE_KEYGENERATE_SEED              (16U)
#define CRYPTO_KE_KEYGENERATE_ALGORITHM         (17U)
#define CRYPTO_KE_KEYGENERATE_CURVETYPE         (29U)

/** [SWS_Csm_01022] Key element indices for Key Wrap / Unwrap */
#define CRYPTO_KE_KEYWRAP_KEY                   (1U)
#define CRYPTO_KE_KEYWRAP_HEADER                (2U)

/*=============================================================================
 *  Callback use-port types
 *===========================================================================*/

typedef uint8 Csm_JobInterfaceUsePortType;

#define CRYPTO_USE_FNC              ((Csm_JobInterfaceUsePortType)0x00U)
#define CRYPTO_USE_PORT             ((Csm_JobInterfaceUsePortType)0x01U)
#define CRYPTO_USE_PORT_OPTIMIZED   ((Csm_JobInterfaceUsePortType)0x02U)

#endif /* CRYPTO_GENERAL_TYPES_H */
