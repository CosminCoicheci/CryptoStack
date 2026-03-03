# Requirements That Cannot Be Implemented in Source Code Alone

This document lists AUTOSAR CP R24-11 CSM (SWS_Csm) requirements that cannot
be fully realised in a standalone C source implementation because they depend
on tooling, ARXML configuration generation, OS/RTE integration, or runtime
behaviour of external modules (CryIf, Crypto Driver, DET, SchM).

## 1. Configuration-Tool / ARXML-Generated Requirements

These requirements describe container structures, multiplicity rules, and
parameter constraints that are enforced by the AUTOSAR configuration tool and
the generated ARXML – not by handwritten C code.

| Requirement | Title / Summary | Reason |
|---|---|---|
| SWS_Csm_01070 | CsmGeneral container parameters | ARXML container definition – implemented as #defines in Csm_Cfg.h |
| SWS_Csm_01071 | CsmPrimitives container | ARXML multiplicity and structure |
| SWS_Csm_01072 | CsmHashConfig / CsmMacGenerateConfig / etc. | Per-primitive ARXML containers |
| SWS_Csm_01074 | CsmJob container definition | ARXML generation – approximated in Csm_Cfg |
| SWS_Csm_01075 | CsmJobPrimitiveRef | ARXML symbolic reference |
| SWS_Csm_01076 | CsmJobKeyRef | ARXML symbolic reference |
| SWS_Csm_01077 | CsmJobUsePort | ARXML port configuration |
| SWS_Csm_01079 | CsmKey container | ARXML generation – approximated in Csm_Cfg |
| SWS_Csm_01080 | CsmKeyRef (CryIfKeyRef) | ARXML symbolic reference |
| SWS_Csm_01081 | CsmQueue container | ARXML generation – approximated in Csm_Cfg |
| SWS_Csm_01082 | CsmQueueRef (CryIfChannelRef) | ARXML symbolic reference |
| SWS_Csm_01083 | CsmCallback container | ARXML container |
| SWS_Csm_01084 | CsmCallbackFunc reference | ARXML symbolic reference |
| SWS_Csm_01086 | CsmCustomSyncDispatcher | ARXML container for custom sync |

## 2. RTE / BSW Scheduler Integration Requirements

| Requirement | Title / Summary | Reason |
|---|---|---|
| SWS_Csm_00479 | Csm_MainFunction scheduling | Actual cyclic scheduling is done by the BSW Scheduler (SchM). The function itself is implemented; its periodic invocation is an OS/RTE concern. |
| SWS_Csm_00506 | CSM shall use CRYIF interfaces | Implemented as calls to CryIf_* stubs; real binding is an integration concern. |
| SWS_Csm_91100 | Mandatory external interfaces | External interface availability is an integration/linker concern. Stub headers provided. |
| SWS_Csm_91101 | Optional external interface (Det_ReportError) | Guarded by CSM_DEV_ERROR_DETECT; real DET is provided by platform. |

## 3. Requirements That Are Specification-Level Constraints (Non-Functional)

| Requirement | Title / Summary | Reason |
|---|---|---|
| SWS_Csm_00001 | CSM shall access CRYIF | Architectural constraint – satisfied by #include and calls. |
| SWS_Csm_00068 | Imported types | Satisfied by including Std_Types.h and Crypto_GeneralTypes.h. |
| SWS_Csm_00186 | Csm_Init shall NOT initialise CRYIF | Negative constraint – verified by absence of CryIf_Init call. |
| SWS_Csm_91004 | Development error classification table | Informational table – error codes defined as macros. |
| SWS_Csm_91043 | Std_ReturnType extension values | Informational table – values defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01089 | Runtime error classification table | Informational table – CSM_E_QUEUE_FULL defined. |
| SWS_Csm_01022 | Key element index definitions | Defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01028 | Crypto_JobStateType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01031 | Crypto_ServiceInfoType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01039 | Crypto_OperationModeType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01047 | Crypto_AlgorithmFamilyType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01048 | Crypto_AlgorithmModeType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_91005 | Crypto_PrimitiveInfoType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01009 | Crypto_JobPrimitiveInputOutputType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01012 | Crypto_JobPrimitiveInfoType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01013 | Crypto_JobType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_91024 | Crypto_InputOutputRedirectionConfigType | Type defined in Crypto_GeneralTypes.h. |
| SWS_Csm_01085 | Csm_ConfigType | Type defined in Csm.h. |
| SWS_Csm_00971 | Csm_CallbackType | Typedef defined in Csm.h. |

## 4. Runtime-Behaviour Requirements Verified Only at Integration

| Requirement | Title / Summary | Reason |
|---|---|---|
| SWS_Csm_00036 | Re-queue on CRYPTO_E_BUSY | Logic is in Csm_MainFunction; actual busy behaviour depends on Crypto Driver. |
| SWS_Csm_00023 | Async job enqueue on E_OK | Implemented in Csm_QueueJob; actual async completion depends on CryIf callback. |
| SWS_Csm_00024 | Priority-sorted queue | Implemented in Csm_QueueJob insertion logic. |

## Summary

All **functional** API requirements (Csm_Init, Csm_Hash, Csm_MacGenerate,
Csm_Encrypt, Csm_Decrypt, Csm_AEADEncrypt, Csm_AEADDecrypt,
Csm_SignatureGenerate, Csm_SignatureVerify, Csm_RandomGenerate,
Csm_KeyElementSet, Csm_KeySetValid, Csm_KeySetInvalid, Csm_KeyGetStatus,
Csm_KeyElementGet, Csm_KeyElementCopy, Csm_KeyElementCopyPartial,
Csm_KeyCopy, Csm_RandomSeed, Csm_KeyGenerate, Csm_KeyDerive,
Csm_KeyExchangeCalcPubVal, Csm_KeyExchangeCalcSecret, Csm_JobKeySetValid,
Csm_JobKeySetInvalid, Csm_JobRandomSeed, Csm_JobKeyGenerate,
Csm_JobKeyDerive, Csm_JobKeyExchangeCalcPubVal, Csm_JobKeyExchangeCalcSecret,
Csm_JobKeyWrap, Csm_JobKeyUnwrap, Csm_SaveContextJob, Csm_RestoreContextJob,
Csm_CancelJob, Csm_CustomService, Csm_CustomSync, Csm_CallbackNotification,
Csm_MainFunction, Csm_GetVersionInfo) are **implemented** with requirement
traceability labels in the source code.

Requirements listed above are either:
- enforced by ARXML tooling (not handwritten code),
- informational / type-definition requirements (satisfied by type headers), or
- integration-level concerns that require the full AUTOSAR platform.
