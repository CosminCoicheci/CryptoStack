/**
 * \file    CryIf.h
 * \brief   AUTOSAR Crypto Interface stub header
 *
 * Provides the external function declarations that the CSM calls into the
 * Crypto Interface (CryIf) layer.  In a real integration these are provided
 * by the CryIf module.
 *
 * References:
 * [SWS_Csm_91100] Mandatory interfaces required by module Csm
 */

#ifndef CRYIF_H
#define CRYIF_H

#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"

/* [SWS_Csm_91100] CryIf_ProcessJob */
extern Std_ReturnType CryIf_ProcessJob(
    uint32 channelId,
    Crypto_JobType* job
);

/* [SWS_Csm_91100] CryIf_CancelJob */
extern Std_ReturnType CryIf_CancelJob(
    uint32 channelId,
    Crypto_JobType* job
);

/* [SWS_Csm_91100] CryIf_KeyElementSet */
extern Std_ReturnType CryIf_KeyElementSet(
    uint32 cryIfKeyId,
    uint32 keyElementId,
    const uint8* keyElementPtr,
    uint32 keyElementLength
);

/* [SWS_Csm_91100] CryIf_KeySetValid */
extern Std_ReturnType CryIf_KeySetValid(
    uint32 cryIfKeyId
);

/* CryIf_KeySetInvalid */
extern Std_ReturnType CryIf_KeySetInvalid(
    uint32 cryIfKeyId
);

/* CryIf_KeyGetStatus */
extern Std_ReturnType CryIf_KeyGetStatus(
    uint32 cryIfKeyId,
    Crypto_KeyStatusType* keyStatusPtr
);

/* [SWS_Csm_91100] CryIf_KeyElementGet */
extern Std_ReturnType CryIf_KeyElementGet(
    uint32 cryIfKeyId,
    uint32 keyElementId,
    uint8* keyElementPtr,
    uint32* keyElementLengthPtr
);

/* [SWS_Csm_91100] CryIf_KeyElementCopy */
extern Std_ReturnType CryIf_KeyElementCopy(
    uint32 cryIfKeyId,
    uint32 keyElementId,
    uint32 targetCryIfKeyId,
    uint32 targetKeyElementId
);

/* [SWS_Csm_91100] CryIf_KeyElementCopyPartial */
extern Std_ReturnType CryIf_KeyElementCopyPartial(
    uint32 cryIfKeyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetCryIfKeyId,
    uint32 targetKeyElementId
);

/* [SWS_Csm_91100] CryIf_KeyCopy */
extern Std_ReturnType CryIf_KeyCopy(
    uint32 cryIfKeyId,
    uint32 targetCryIfKeyId
);

/* [SWS_Csm_91100] CryIf_RandomSeed */
extern Std_ReturnType CryIf_RandomSeed(
    uint32 cryIfKeyId,
    const uint8* seedPtr,
    uint32 seedLength
);

/* [SWS_Csm_91100] CryIf_KeyGenerate */
extern Std_ReturnType CryIf_KeyGenerate(
    uint32 cryIfKeyId
);

/* CryIf_KeyDerive */
extern Std_ReturnType CryIf_KeyDerive(
    uint32 cryIfKeyId,
    uint32 targetCryIfKeyId
);

/* CryIf_KeyExchangeCalcPubVal */
extern Std_ReturnType CryIf_KeyExchangeCalcPubVal(
    uint32 cryIfKeyId,
    uint8* publicValuePtr,
    uint32* publicValueLengthPtr
);

/* [SWS_Csm_91100] CryIf_KeyExchangeCalcSecret */
extern Std_ReturnType CryIf_KeyExchangeCalcSecret(
    uint32 cryIfKeyId,
    const uint8* partnerPublicValuePtr,
    uint32 partnerPublicValueLength
);

/* CryIf_CustomSync */
extern Std_ReturnType CryIf_CustomSync(
    uint32 dispatchId,
    uint32 cryIfKeyId,
    uint32 keyElementId,
    uint32 targetCryIfKeyId,
    uint32 targetKeyElementId,
    const uint8* inputPtr,
    uint32 inputLength,
    uint8* outputPtr,
    uint32* outputLengthPtr,
    uint8* secondaryOutputPtr,
    uint32* secondaryOutputLengthPtr
);

#endif /* CRYIF_H */
