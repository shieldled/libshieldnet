# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# Compiles every public header (include/shieldnet/*.h, port/*.h) alone, the way a
# consumer includes it, and fails if one does not compile:
#   - CHECK=inline  followed by a recursive and a variadic inline function, which
#                   gcc refuses where a header made `inline` always_inline;
#   - CHECK=macro   followed by a test that `inline` is not a macro;
#   - CHECK=parse   the header alone (used for C++, where a C11 keyword fails).
#
#   cmake -DCOMPILER=gcc -DFLAGS=-std=c11 -DLANGUAGE=c -DCHECK=inline \
#         -DWORK=<scratch directory> -P test/sn/headers_compile.cmake
# FLAGS is a list (several flags: -std=c11;-O0). A header added later is covered.

cmake_minimum_required(VERSION 3.13)

get_filename_component(SN_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
include(${SN_ROOT}/shieldnet.cmake)
set(INCLUDES "")
foreach(d ${SHIELDNET_INCLUDE_DIRS})
    list(APPEND INCLUDES "-I${d}")
endforeach()

set(BODY "int sn_header_compiled;\n")
if(CHECK STREQUAL "inline")
    set(BODY [=[
#include <stdarg.h>
static inline int depth(const int *n) { return *n ? 1 + depth(n + 1) : 0; }
int recursive(const int *n);
int recursive(const int *n) { return depth(n); }
static inline int total(int n, ...)
{
    va_list ap;
    int t = 0;
    va_start(ap, n);
    while (n-- > 0) t += va_arg(ap, int);
    va_end(ap);
    return t;
}
int variadic(int a, int b);
int variadic(int a, int b) { return total(2, a, b); }
]=])
elseif(CHECK STREQUAL "macro")
    string(PREPEND BODY [=[
#ifdef inline
#error "the header defines inline as a macro"
#endif
]=])
elseif(NOT CHECK STREQUAL "parse")
    message(FATAL_ERROR "headers_compile: CHECK is inline, macro or parse, not '${CHECK}'")
endif()

file(GLOB HEADERS "${SN_ROOT}/include/shieldnet/*.h" "${SN_ROOT}/port/*.h")
if(NOT HEADERS)
    message(FATAL_ERROR "headers_compile: no public header found under ${SN_ROOT}")
endif()
file(MAKE_DIRECTORY "${WORK}")
set(FAILED "")
foreach(h ${HEADERS})
    get_filename_component(name "${h}" NAME_WE)
    set(tu "${WORK}/${name}.${LANGUAGE}")
    file(WRITE "${tu}" "#include \"${h}\"\n${BODY}")
    execute_process(
        COMMAND ${COMPILER} ${FLAGS} ${INCLUDES} -x ${LANGUAGE} -c "${tu}" -o "${tu}.o"
        RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE out)
    if(NOT rc EQUAL 0)
        message("${out}")
        list(APPEND FAILED "${name}.h")
    endif()
endforeach()
if(FAILED)
    message(FATAL_ERROR "headers_compile: ${COMPILER} ${FLAGS} (${CHECK}) fails on: ${FAILED}")
endif()
list(LENGTH HEADERS n)
message(STATUS "headers_compile: ${n} headers ok")
