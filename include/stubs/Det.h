/**
 * \file    Det.h
 * \brief   AUTOSAR Default Error Tracer stub header
 *
 * Provides stub declarations for DET error reporting used by CSM.
 * [SWS_Csm_91101] Optional interface: Det_ReportError
 * [SWS_Csm_91100] Mandatory interface: Det_ReportRuntimeError
 */

#ifndef DET_H
#define DET_H

#include "Std_Types.h"

/**
 * \brief   Report a development error to DET.
 * \param   ModuleId   Module ID of the calling module
 * \param   InstanceId Instance ID
 * \param   ApiId      API service ID where error occurred
 * \param   ErrorId    Error ID
 * \return  E_OK always (stub)
 */
extern Std_ReturnType Det_ReportError(
    uint16 ModuleId,
    uint8  InstanceId,
    uint8  ApiId,
    uint8  ErrorId
);

/**
 * \brief   Report a runtime error to DET.
 * \param   ModuleId   Module ID of the calling module
 * \param   InstanceId Instance ID
 * \param   ApiId      API service ID where error occurred
 * \param   ErrorId    Error ID
 * \return  E_OK always (stub)
 */
extern Std_ReturnType Det_ReportRuntimeError(
    uint16 ModuleId,
    uint8  InstanceId,
    uint8  ApiId,
    uint8  ErrorId
);

#endif /* DET_H */
