/**
 * \file    Csm_Cbk.h
 * \brief   AUTOSAR Crypto Service Manager – Callback Header
 *
 * Contains the callback notification declaration provided by the CSM module
 * to be called by the Crypto Interface (CryIf).
 *
 * \par     Specification Reference
 *          AUTOSAR_CP_SWS_CryptoServiceManager R24-11
 *
 * [SWS_Csm_00970] The CSM module shall provide a callback notification
 *                  function that can be used by the underlying Crypto
 *                  Interface.
 */

#ifndef CSM_CBK_H
#define CSM_CBK_H

#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"

/**
 * [SWS_Csm_00970] Csm_CallbackNotification
 *
 * Called by CryIf when an asynchronous job has finished processing.
 *
 * \param[in] job     Pointer to the job that completed.
 * \param[in] result  Result of the crypto operation.
 */
extern void Csm_CallbackNotification(
    Crypto_JobType* job,
    Crypto_ResultType result
);

#endif /* CSM_CBK_H */
