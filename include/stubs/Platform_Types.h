/**
 * \file    Platform_Types.h
 * \brief   AUTOSAR Platform Types stub header
 *
 * Minimal stub providing basic AUTOSAR platform types.
 */

#ifndef PLATFORM_TYPES_H
#define PLATFORM_TYPES_H

#include <stdint.h>

typedef uint8_t   uint8;
typedef uint16_t  uint16;
typedef uint32_t  uint32;
typedef int8_t    sint8;
typedef int16_t   sint16;
typedef int32_t   sint32;
typedef uint8_t   boolean;

#ifndef TRUE
#define TRUE   ((boolean)1U)
#endif

#ifndef FALSE
#define FALSE  ((boolean)0U)
#endif

#endif /* PLATFORM_TYPES_H */
