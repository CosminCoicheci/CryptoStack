/**
 * \file    Std_Types.h
 * \brief   AUTOSAR Standard Types stub header
 *
 * This is a minimal stub providing the standard AUTOSAR types required by the
 * Crypto Service Manager (CSM) module. In a real AUTOSAR integration this
 * header is supplied by the platform.
 *
 * \par     AUTOSAR Module
 *          Standard Types (Std)
 */

#ifndef STD_TYPES_H
#define STD_TYPES_H

/*=============================================================================
 *  Includes
 *===========================================================================*/
#include "Platform_Types.h"

/*=============================================================================
 *  Type Definitions
 *===========================================================================*/

/** \brief Standard return type used by AUTOSAR BSW modules. */
typedef uint8 Std_ReturnType;

/** \brief Version information structure. */
typedef struct
{
    uint16 vendorID;
    uint16 moduleID;
    uint8  sw_major_version;
    uint8  sw_minor_version;
    uint8  sw_patch_version;
} Std_VersionInfoType;

/*=============================================================================
 *  Defines
 *===========================================================================*/

#ifndef E_OK
/** \brief Service return value indicating success. */
#define E_OK        ((Std_ReturnType)0x00U)
#endif

#ifndef E_NOT_OK
/** \brief Service return value indicating general failure. */
#define E_NOT_OK    ((Std_ReturnType)0x01U)
#endif

#ifndef STD_ON
#define STD_ON      (0x01U)
#endif

#ifndef STD_OFF
#define STD_OFF     (0x00U)
#endif

#ifndef NULL_PTR
#define NULL_PTR    ((void *)0)
#endif

#endif /* STD_TYPES_H */
