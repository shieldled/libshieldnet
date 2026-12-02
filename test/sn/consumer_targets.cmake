# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# The root project's own checks are built and run by the root build only: a
# project that adds the library with add_subdirectory (consumer/) builds and runs
# the library and its own test, and none of them.
#
#   cmake -DGENERATOR=<g> -DCOMPILER=<cc> -DWORK=<scratch directory> \
#         [-DC_FLAGS=<flags>] [-DLINKER_FLAGS=<flags>] -P test/sn/consumer_targets.cmake

cmake_minimum_required(VERSION 3.13)

get_filename_component(SN_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(CHECKS shieldnet_link_check shieldnet_client_link_check sn_encoders)

function(run what)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE out)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "consumer_targets: ${what} failed:\n${out}")
    endif()
    set(OUT "${out}" PARENT_SCOPE)
endfunction()

# Configure src in a fresh tree; the names ctest lists there go to TESTS.
function(configure src dir)
    file(REMOVE_RECURSE "${dir}")
    run("configuring ${src}" ${CMAKE_COMMAND} -S "${src}" -B "${dir}" -G "${GENERATOR}"
        -DCMAKE_C_COMPILER=${COMPILER} "-DCMAKE_C_FLAGS=${C_FLAGS}"
        "-DCMAKE_EXE_LINKER_FLAGS=${LINKER_FLAGS}")
    run("listing the tests of ${src}" ${CMAKE_COMMAND} -E chdir "${dir}" ${CMAKE_CTEST_COMMAND} -N)
    string(REGEX MATCHALL "Test +#[0-9]+: [^\n]+" tests "${OUT}")
    string(REGEX REPLACE "Test +#[0-9]+: " "" tests "${tests}")
    set(TESTS "${tests}" PARENT_SCOPE)
endfunction()

configure("${CMAKE_CURRENT_LIST_DIR}/consumer" "${WORK}/consumer")
if(NOT "${TESTS}" STREQUAL "consumer")
    message(SEND_ERROR "consumer_targets: a consumer's tests are '${TESTS}', not its own alone")
endif()
run("building the consumer" ${CMAKE_COMMAND} --build "${WORK}/consumer" --config Debug)
foreach(t ${CHECKS})
    file(GLOB_RECURSE built "${WORK}/consumer/${t}" "${WORK}/consumer/${t}.exe")
    if(built)
        message(SEND_ERROR "consumer_targets: a consumer's default target builds ${t}")
    endif()
endforeach()
run("the consumer's test" ${CMAKE_COMMAND} -E chdir "${WORK}/consumer" ${CMAKE_CTEST_COMMAND} -C Debug)

configure("${SN_ROOT}" "${WORK}/root")
foreach(t ${CHECKS})
    if(NOT "${t}" IN_LIST TESTS)
        message(SEND_ERROR "consumer_targets: the root build lost ${t}")
    endif()
endforeach()
