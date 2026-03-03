/**
 * \file    Compiler.h
 * \brief   AUTOSAR Compiler Abstraction stub header
 */

#ifndef COMPILER_H
#define COMPILER_H

#define FUNC(rettype, memclass)             rettype
#define P2VAR(ptrtype, memclass, ptrclass)  ptrtype *
#define P2CONST(ptrtype, memclass, ptrclass) const ptrtype *
#define CONSTP2VAR(ptrtype, memclass, ptrclass)  ptrtype * const
#define CONSTP2CONST(ptrtype, memclass, ptrclass) const ptrtype * const
#define VAR(type, memclass)                 type
#define CONST(type, memclass)               const type
#define STATIC                              static

#endif /* COMPILER_H */
