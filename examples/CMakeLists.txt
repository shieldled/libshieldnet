# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
#
# The example device and client (examples/README.md). Standalone:
#
#   cmake -S examples -B build/examples && cmake --build build/examples
#   ctest --test-dir build/examples
cmake_minimum_required(VERSION 3.13)
project(shieldnet_examples C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(SHIELDNET_DIR ${CMAKE_CURRENT_SOURCE_DIR}/..)
find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "$ENV{HOME}/.local/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
pkg_check_modules(SODIUM REQUIRED libsodium>=1.0.19) # crypto_kdf_hkdf_sha256_* first shipped in 1.0.19
find_package(Threads REQUIRED)
link_directories(${SODIUM_LIBRARY_DIRS})

include(${SHIELDNET_DIR}/shieldnet.cmake)

# The device needs both roles' sources (SHIELDNET_SOURCES) and the OS port.
add_executable(led_device
    led_device.c
    ${SHIELDNET_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
    ${SHIELDNET_PORT_POSIX_SOURCES}
)
# The client needs only the client sources; the OS port gives it a clock.
add_executable(led_client
    led_client.c
    ${SHIELDNET_CLIENT_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
    ${SHIELDNET_PORT_POSIX_SOURCES}
)
# led_client behind test/icmp/icmp_shim.h, for the ICMP test below.
add_executable(led_client_icmp
    ${SHIELDNET_DIR}/test/icmp/led_client_icmp.c
    ${SHIELDNET_CLIENT_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
    ${SHIELDNET_PORT_POSIX_SOURCES}
)
# led_client behind test/drain/drain_shim.h, for the drain test below.
add_executable(led_client_drain
    ${SHIELDNET_DIR}/test/drain/led_client_drain.c
    ${SHIELDNET_CLIENT_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
    ${SHIELDNET_PORT_POSIX_SOURCES}
)
# led_device behind test/icmp/mtu_shim.h, for the same test.
add_executable(led_device_icmp
    ${SHIELDNET_DIR}/test/icmp/led_device_icmp.c
    ${SHIELDNET_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
    ${SHIELDNET_PORT_POSIX_SOURCES}
)
foreach(t led_device led_client led_client_icmp led_client_drain led_device_icmp)
    target_include_directories(${t} PRIVATE ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
    target_compile_options(${t} PRIVATE -Wall -Wextra)
endforeach()

# led_device <-> led_client over loopback (examples/led_loopback.sh).
enable_testing()
add_test(NAME led_loopback
         COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/led_loopback.sh
                 $<TARGET_FILE:led_device> $<TARGET_FILE:led_client>)
set_tests_properties(led_loopback PROPERTIES TIMEOUT 60)

# led_client and ICMP errors (test/icmp/client_icmp.sh).
add_test(NAME led_client_icmp
         COMMAND sh ${SHIELDNET_DIR}/test/icmp/client_icmp.sh led
                 $<TARGET_FILE:led_device_icmp> $<TARGET_FILE:led_client_icmp>)
set_tests_properties(led_client_icmp PROPERTIES TIMEOUT 120)

# led_client and datagrams waiting when a timer expires (test/drain/client_drain.sh).
add_test(NAME led_client_drain
         COMMAND sh ${SHIELDNET_DIR}/test/drain/client_drain.sh led
                 $<TARGET_FILE:led_device> $<TARGET_FILE:led_client_drain>)
set_tests_properties(led_client_drain PROPERTIES TIMEOUT 120)
