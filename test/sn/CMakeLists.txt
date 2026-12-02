# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.13)
project(sn_kdf_test C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# The library root is two levels up from test/sn/.
set(SHIELDNET_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../..)

find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "$ENV{HOME}/.local/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
pkg_check_modules(SODIUM REQUIRED libsodium>=1.0.19) # crypto_kdf_hkdf_sha256_* first shipped in 1.0.19
link_directories(${SODIUM_LIBRARY_DIRS})
find_package(Threads REQUIRED)

# The OS port under test: Win32 on Windows (ci/cross-windows.sh), POSIX elsewhere.
# ThreadSanitizer targets are built only where TSan exists (not on Windows).
if(WIN32)
    set(SN_TEST_OS_PORT ${SHIELDNET_DIR}/port/shieldnet_os_win32.c)
    set(SN_TSAN OFF)
else()
    set(SN_TEST_OS_PORT ${SHIELDNET_DIR}/port/shieldnet_os_posix.c)
    set(SN_TSAN ON)
endif()

add_executable(sn_kdf_test
    test_sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
)
add_executable(sn_source_test
    test_sn_source.c
    ${SHIELDNET_DIR}/src/sn_source.c
)
target_include_directories(sn_source_test PRIVATE ${SHIELDNET_DIR}/include)
target_compile_options(sn_source_test PRIVATE -Wall -Wextra -Wpedantic)

# examples/example_util.h, a POSIX header.
if(NOT WIN32)
    add_executable(sn_example_util_test
        test_sn_example_util.c
        ${SHIELDNET_DIR}/src/sn_source.c
    )
    target_include_directories(sn_example_util_test PRIVATE ${SHIELDNET_DIR}/include ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(sn_example_util_test PRIVATE ${SODIUM_LIBRARIES})
    target_compile_options(sn_example_util_test PRIVATE -Wall -Wextra -Wno-unused-function)
endif()

add_executable(sn_pts_test test_sn_pts.c)
target_include_directories(sn_pts_test PRIVATE ${SHIELDNET_DIR}/include)
target_compile_options(sn_pts_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_tables_test
    test_sn_tables.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_demux.c
)
target_include_directories(sn_tables_test PRIVATE ${SHIELDNET_DIR}/include ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_tables_test PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sn_tables_test PRIVATE ${SODIUM_LIBRARIES})
target_link_directories(sn_tables_test PRIVATE ${SODIUM_LIBRARY_DIRS})
add_test(NAME sn_tables COMMAND sn_tables_test)

add_executable(sn_demux_test
    test_sn_demux.c
    ${SHIELDNET_DIR}/src/sn_demux.c
    ${SHIELDNET_DIR}/src/sn_source.c
)
target_include_directories(sn_demux_test PRIVATE ${SHIELDNET_DIR}/include)
target_compile_options(sn_demux_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_device_test
    test_sn_device.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SN_TEST_OS_PORT}
)
target_include_directories(sn_device_test PRIVATE ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_device_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_device_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_finish_test
    test_sn_finish.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SN_TEST_OS_PORT}
)
target_include_directories(sn_finish_test PRIVATE ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_finish_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_finish_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_agent_dispatch_test
    test_sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
    ${SHIELDNET_DIR}/vendor/lz4.c
)
target_include_directories(sn_agent_dispatch_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_agent_dispatch_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_agent_dispatch_test PRIVATE -Wall -Wextra)

add_executable(sn_app_frame_test
    test_sn_app_frame.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/vendor/lz4.c
)
target_include_directories(sn_app_frame_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor
    ${SHIELDNET_DIR}/test          # sn_vectors.h (message-layer vectors)
    ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_app_frame_test PRIVATE ${SODIUM_LIBRARIES})
target_compile_options(sn_app_frame_test PRIVATE -Wall -Wextra)

add_executable(sn_command_test
    test_sn_command.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
)
target_include_directories(sn_command_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_command_test PRIVATE -Wall -Wextra)

# The extension hook and the core's own brightness and modes.
add_executable(sn_ext_test
    test_sn_ext.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
)
target_include_directories(sn_ext_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_ext_test PRIVATE -Wall -Wextra -Wpedantic)

# The same test with the pts capability compiled in (CONFIG_SLED_PTS).
add_executable(sn_command_pts_test
    test_sn_command.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
)
target_include_directories(sn_command_pts_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_command_pts_test PRIVATE -Wall -Wextra)
target_compile_definitions(sn_command_pts_test PRIVATE CONFIG_SLED_PTS)

# Log lines a peer can trigger are written once. esp_log_fake comes first on the
# include path so SHIELDNET_LOG_ESP_IDF finds its counting esp_log.h.
add_executable(sn_command_log_test
    test_sn_command_log.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c)
target_include_directories(sn_command_log_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/esp_log_fake
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_command_log_test PRIVATE -Wall -Wextra)
target_compile_definitions(sn_command_log_test PRIVATE
    SHIELDNET_LOG_ESP_IDF CONFIG_SLED_PTS)

# One source, two capability configurations.
foreach(t sn_caps_test sn_caps_pts_test)
    add_executable(${t} test_sn_caps.c
        ${SHIELDNET_DIR}/src/command.c
        ${SHIELDNET_DIR}/src/frame.c)
    target_include_directories(${t} PRIVATE
        ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
        ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
    target_compile_options(${t} PRIVATE -Wall -Wextra -Wpedantic)
endforeach()
target_compile_definitions(sn_caps_pts_test PRIVATE CONFIG_SLED_PTS)

foreach(t sn_client_e2e_test sn_client_e2e_small_queue_test)
add_executable(${t}
    test_sn_client_e2e.c
    ${SHIELDNET_DIR}/src/sn_client.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/vendor/lz4.c
    ${SHIELDNET_DIR}/src/sn_client_wire.c
    ${SHIELDNET_DIR}/src/sn_client_session.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_demux.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(${t} PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
    ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(${t} PRIVATE -Wall -Wextra)
endforeach()
# sn_agent_respond sends a 2600-byte body below (more than one KCP segment).
target_compile_definitions(sn_client_e2e_test PRIVATE SHIELDNET_MAX_RESPONSE_BODY=4096)
# #5 claim 5 alone, at the send queue design/transport.md 11 recommends for a
# constrained board.
target_compile_definitions(sn_client_e2e_small_queue_test PRIVATE
    SN_TEST_SMALL_QUEUE SN_SEND_QUEUE_MAX=6144)

foreach(t sn_outage_test sn_outage_dead_link_test)
add_executable(${t}
    test_sn_outage.c
    ${SHIELDNET_DIR}/src/sn_client.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/vendor/lz4.c
    ${SHIELDNET_DIR}/src/sn_client_wire.c
    ${SHIELDNET_DIR}/src/sn_client_session.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_demux.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(${t} PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
    ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(${t} PRIVATE -Wall -Wextra)
endforeach()
# A build may define SN_KCP_DEAD_LINK.
target_compile_definitions(sn_outage_dead_link_test PRIVATE
    SN_KCP_DEAD_LINK=24 SN_TEST_DEAD_LINK=24)

# Tests on the e2e test's two ends (client_e2e_harness.h includes it).
get_target_property(SN_CLIENT_E2E_SOURCES sn_client_e2e_test SOURCES)
list(REMOVE_ITEM SN_CLIENT_E2E_SOURCES test_sn_client_e2e.c)
foreach(t pad bound)
    add_executable(sn_client_${t}_test test_sn_client_${t}.c ${SN_CLIENT_E2E_SOURCES})
    target_include_directories(sn_client_${t}_test PRIVATE
        ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
        ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(sn_client_${t}_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
    target_compile_options(sn_client_${t}_test PRIVATE -Wall -Wextra)
    target_compile_definitions(sn_client_${t}_test PRIVATE SHIELDNET_MAX_RESPONSE_BODY=4096)
endforeach()

add_executable(sn_empty_segment_test test_sn_empty_segment.c ${SN_CLIENT_E2E_SOURCES})
target_include_directories(sn_empty_segment_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
    ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_empty_segment_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_empty_segment_test PRIVATE -Wall -Wextra)
target_compile_definitions(sn_empty_segment_test PRIVATE SHIELDNET_MAX_RESPONSE_BODY=4096)

add_executable(sn_client_test
    test_sn_client.c
    ${SHIELDNET_DIR}/src/sn_client.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/vendor/lz4.c
    ${SHIELDNET_DIR}/src/sn_client_wire.c
    ${SHIELDNET_DIR}/src/sn_client_session.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_demux.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_client_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_client_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_client_test PRIVATE -Wall -Wextra)

# On the e2e test's two ends (client_e2e_harness.h includes it).
get_target_property(SN_CLIENT_CARRY_SOURCES sn_client_e2e_test SOURCES)
list(REMOVE_ITEM SN_CLIENT_CARRY_SOURCES test_sn_client_e2e.c)
add_executable(sn_client_carry_test test_sn_client_carry.c ${SN_CLIENT_CARRY_SOURCES})
target_include_directories(sn_client_carry_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
    ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_client_carry_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_client_carry_test PRIVATE -Wall -Wextra)
target_compile_definitions(sn_client_carry_test PRIVATE SHIELDNET_MAX_RESPONSE_BODY=4096)

add_executable(sn_client_session_test
    test_sn_client_session.c # includes src/sn_client_session.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_client_session_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_client_session_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_client_session_test PRIVATE -Wall -Wextra)

# On the e2e test's two ends (client_e2e_harness.h includes it).
get_target_property(SN_CLIENT_SINKS_SOURCES sn_client_e2e_test SOURCES)
list(REMOVE_ITEM SN_CLIENT_SINKS_SOURCES test_sn_client_e2e.c)
add_executable(sn_client_sinks_test test_sn_client_sinks.c ${SN_CLIENT_SINKS_SOURCES})
target_include_directories(sn_client_sinks_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port
    ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_client_sinks_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_client_sinks_test PRIVATE -Wall -Wextra)
target_compile_definitions(sn_client_sinks_test PRIVATE SHIELDNET_MAX_RESPONSE_BODY=4096)

add_executable(sn_client_wire_test
    test_sn_client_wire.c
    ${SHIELDNET_DIR}/src/sn_client_wire.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SN_TEST_OS_PORT}
)
target_include_directories(sn_client_wire_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_client_wire_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_client_wire_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_os_test
    test_sn_os.c
    ${SN_TEST_OS_PORT}
)
target_include_directories(sn_os_test PRIVATE ${SHIELDNET_DIR}/port)
target_compile_options(sn_os_test PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(sn_os_test PRIVATE Threads::Threads)

# The FreeRTOS port's sleep, against stand-in headers, at the tick rates FreeRTOS
# and ESP-IDF projects use.
foreach(hz 100 1000)
    add_executable(sn_os_freertos_${hz}_test
        test_sn_os_freertos.c
        ${SHIELDNET_DIR}/port/shieldnet_os_freertos.c
    )
    target_include_directories(sn_os_freertos_${hz}_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/freertos_fake ${SHIELDNET_DIR}/port)
    target_compile_definitions(sn_os_freertos_${hz}_test PRIVATE configTICK_RATE_HZ=${hz})
    target_compile_options(sn_os_freertos_${hz}_test PRIVATE -Wall -Wextra)
endforeach()

# ThreadSanitizer variant — the concurrency primitives are only meaningfully
# race-checked here (§10's platform lock hazards still need real hardware).
if(SN_TSAN)
add_executable(sn_os_test_tsan
    test_sn_os.c
    ${SN_TEST_OS_PORT}
)
target_include_directories(sn_os_test_tsan PRIVATE ${SHIELDNET_DIR}/port)
target_compile_options(sn_os_test_tsan PRIVATE -Wall -Wextra -Wpedantic -fsanitize=thread -g)
target_link_options(sn_os_test_tsan PRIVATE -fsanitize=thread)
target_link_libraries(sn_os_test_tsan PRIVATE Threads::Threads)
endif()
target_include_directories(sn_kdf_test PRIVATE
    ${SHIELDNET_DIR}/include
    ${SHIELDNET_DIR}/test          # sn_vectors.h: test/gen_sn_vectors.py over shieldnet-protocol/vectors
    ${SODIUM_INCLUDE_DIRS}
)
target_link_libraries(sn_kdf_test PRIVATE ${SODIUM_LIBRARIES})
# ShieldNet sources carry no logging macros, so the stricter set is fine here (unlike the
# protocol.c suites, which drop -Wpedantic for a zero-arg __VA_ARGS__ at old sites).
target_compile_options(sn_kdf_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_replay_test
    test_sn_replay.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SHIELDNET_DIR}/src/sn_wire.c
)
target_include_directories(sn_replay_test PRIVATE ${SHIELDNET_DIR}/include ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_replay_test PRIVATE ${SODIUM_LIBRARIES})
target_compile_options(sn_replay_test PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sn_promote_test
    test_sn_promote.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_promote_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor
    ${SHIELDNET_DIR}/test          # sn_vectors.h (envelope_size)
    ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_promote_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
# ikcp.c is third-party; keep the strict set for our code but tolerate its warnings
target_compile_options(sn_promote_test PRIVATE -Wall -Wextra)

add_executable(sn_kcp_ack_test
    test_sn_kcp_ack.c
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_kcp_ack_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_compile_options(sn_kcp_ack_test PRIVATE -Wall -Wextra)

add_executable(sn_tick_test
    test_sn_tick.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_tick_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_tick_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_tick_test PRIVATE -Wall -Wextra)

# Lock creation that fails (os_fail.c stands in for the OS port).
add_executable(sn_locks_test
    test_sn_locks.c
    os_fail.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_locks_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_locks_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_locks_test PRIVATE -Wall -Wextra)

# The device programs when their locks cannot be created. Not where they do not
# build: Windows, and macOS (SOCK_CLOEXEC).
if(NOT WIN32 AND NOT APPLE)
    include(${SHIELDNET_DIR}/shieldnet.cmake)
    foreach(p led_device sn_host)
        add_executable(${p}_locks_test test_sn_locks_program.c os_fail.c
                       ${SHIELDNET_SOURCES} ${SHIELDNET_VENDOR_SOURCES})
        set_target_properties(${p}_locks_test PROPERTIES C_EXTENSIONS ON)
        target_include_directories(${p}_locks_test PRIVATE
            ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
        target_link_libraries(${p}_locks_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
        target_compile_options(${p}_locks_test PRIVATE -Wall -Wextra)
    endforeach()
    target_compile_definitions(led_device_locks_test PRIVATE
        SN_PROGRAM="${SHIELDNET_DIR}/examples/led_device.c")
    target_compile_definitions(sn_host_locks_test PRIVATE
        SN_PROGRAM="${SHIELDNET_DIR}/host/sn_host.c")
endif()

add_executable(sn_short_send_test
    test_sn_short_send.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
target_include_directories(sn_short_send_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_short_send_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_short_send_test PRIVATE -Wall -Wextra)
# The one configuration in which ikcp_send's partial return is reachable: the
# default cap refuses a 128-segment message before ikcp_send sees it.
target_compile_definitions(sn_short_send_test PRIVATE SN_SEND_QUEUE_MAX=1048576)

set(SN_AGENT_SOURCES
    test_sn_agent.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
)
set(SN_AGENT_TARGETS sn_agent_test)
if(SN_TSAN)
    list(APPEND SN_AGENT_TARGETS sn_agent_test_tsan)
endif()
foreach(t ${SN_AGENT_TARGETS})
    add_executable(${t} ${SN_AGENT_SOURCES})
    target_include_directories(${t} PRIVATE
        ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
    target_compile_options(${t} PRIVATE -Wall -Wextra)
endforeach()
if(SN_TSAN)
    target_compile_options(sn_agent_test_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(sn_agent_test_tsan PRIVATE -fsanitize=thread)
endif()

add_executable(sn_agent_budget_test
    test_sn_agent_budget.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
    ${SHIELDNET_DIR}/vendor/lz4.c
)
target_include_directories(sn_agent_budget_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_agent_budget_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_agent_budget_test PRIVATE -Wall -Wextra)

# The same cases where every timed wait ends 150 ms early, as one can on Windows
# and FreeRTOS (os_fail.c stands in for the OS port).
add_executable(sn_agent_budget_early_test
    test_sn_agent_budget.c
    os_fail.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SHIELDNET_DIR}/vendor/ikcp.c
    ${SHIELDNET_DIR}/vendor/lz4.c
)
target_compile_definitions(sn_agent_budget_early_test PRIVATE SN_EARLY_WAKE_MS=150)
target_include_directories(sn_agent_budget_early_test PRIVATE
    ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
    ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
target_link_libraries(sn_agent_budget_early_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
target_compile_options(sn_agent_budget_early_test PRIVATE -Wall -Wextra)

# The device programs over loopback UDP, each in a child process. Not where they
# do not build: Windows, and macOS (SOCK_CLOEXEC).
if(NOT WIN32 AND NOT APPLE)
    include(${SHIELDNET_DIR}/shieldnet.cmake)
    foreach(t sn_host_test sn_host_raw_test led_device_test)
        add_executable(${t} ${SHIELDNET_SOURCES} ${SHIELDNET_VENDOR_SOURCES}
                       ${SHIELDNET_PORT_POSIX_SOURCES})
        set_target_properties(${t} PROPERTIES C_EXTENSIONS ON)
        target_include_directories(${t} PRIVATE ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
        target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
        target_compile_options(${t} PRIVATE -Wall -Wextra)
    endforeach()
    target_sources(sn_host_test PRIVATE test_sn_host.c)
    target_sources(sn_host_raw_test PRIVATE test_sn_host.c)
    target_sources(led_device_test PRIVATE test_led_device.c)
    # A send queue small enough for one client to fill.
    target_compile_definitions(sn_host_raw_test PRIVATE SN_SEND_QUEUE_MAX=6144)
endif()

# §8.5 promotion interrupted between (a) and (c) by a binding agent.
# SN_TEST_HOOKS compiles in the hook that parks the promoting thread there; no
# other target defines it. The _tsan twin races the same rendezvous under
# ThreadSanitizer (excluded from the ASan job like sn_os_test_tsan).
set(SN_PROMOTE_RACE_SOURCES
    test_sn_promote_race.c
    ${SHIELDNET_DIR}/src/sn_agent_dispatch.c
    ${SHIELDNET_DIR}/src/sn_app_frame.c
    ${SHIELDNET_DIR}/src/sn_agent.c
    ${SHIELDNET_DIR}/src/command.c
    ${SHIELDNET_DIR}/src/frame.c
    ${SHIELDNET_DIR}/src/protocol.c
    ${SHIELDNET_DIR}/src/crypto.c
    ${SHIELDNET_DIR}/src/decompress.c
    ${SHIELDNET_DIR}/src/sn_session.c
    ${SHIELDNET_DIR}/src/sn_device.c
    ${SHIELDNET_DIR}/src/sn_kdf.c
    ${SHIELDNET_DIR}/src/sn_wire.c
    ${SHIELDNET_DIR}/src/sn_source.c
    ${SHIELDNET_DIR}/src/sn_replay.c
    ${SN_TEST_OS_PORT}
    ${SHIELDNET_DIR}/vendor/ikcp.c
    ${SHIELDNET_DIR}/vendor/lz4.c
)
set(SN_PROMOTE_RACE_TARGETS sn_promote_race_test)
if(SN_TSAN)
    list(APPEND SN_PROMOTE_RACE_TARGETS sn_promote_race_test_tsan)
endif()
foreach(t ${SN_PROMOTE_RACE_TARGETS})
    add_executable(${t} ${SN_PROMOTE_RACE_SOURCES})
    target_include_directories(${t} PRIVATE
        ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
        ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(${t} PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
    target_compile_definitions(${t} PRIVATE SN_TEST_HOOKS)
    target_compile_options(${t} PRIVATE -Wall -Wextra)
endforeach()
if(SN_TSAN)
    target_compile_options(sn_promote_race_test_tsan PRIVATE -fsanitize=thread -g)
    target_link_options(sn_promote_race_test_tsan PRIVATE -fsanitize=thread)
endif()

# The public headers used from C++ (test_sn_cxx.cpp). A C++ compiler is optional:
# without one the C++ tests do not exist. A cross build has to name its own, and
# sn_cxx_test needs one whose objects link with the C compiler's: CFLAGS that choose
# an ABI (-m32) have to be in CXXFLAGS as well, or the test does not exist.
if(CMAKE_CXX_COMPILER OR NOT CMAKE_CROSSCOMPILING)
    include(CheckLanguage)
    check_language(CXX)
endif()
if(CMAKE_CXX_COMPILER)
    enable_language(CXX)
    file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/cxx_probe.c "int sn_probe(void) { return 0; }\n")
    file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/cxx_probe.cpp
         "extern \"C\" int sn_probe(void);\nint main() { return sn_probe(); }\n")
    try_compile(SN_CXX_LINKS ${CMAKE_CURRENT_BINARY_DIR}/cxx_probe SOURCES
                ${CMAKE_CURRENT_BINARY_DIR}/cxx_probe.c ${CMAKE_CURRENT_BINARY_DIR}/cxx_probe.cpp)
    if(NOT SN_CXX_LINKS)
        message(STATUS "C and C++ objects do not link with these flags: no sn_cxx test")
    endif()
endif()
if(SN_CXX_LINKS)
    # Every source, on purpose: a header without its C linkage fails this link.
    include(${SHIELDNET_DIR}/shieldnet.cmake)
    add_executable(sn_cxx_test
        test_sn_cxx.cpp
        test_sn_cxx_layout.c
        ${SHIELDNET_SOURCES} ${SHIELDNET_VENDOR_SOURCES}
        ${SN_TEST_OS_PORT}
    )
    target_include_directories(sn_cxx_test PRIVATE
        ${SHIELDNET_DIR}/include ${SHIELDNET_DIR}/include/shieldnet
        ${SHIELDNET_DIR}/port ${SHIELDNET_DIR}/vendor ${SODIUM_INCLUDE_DIRS})
    target_link_libraries(sn_cxx_test PRIVATE ${SODIUM_LIBRARIES} Threads::Threads)
    target_compile_options(sn_cxx_test PRIVATE -Wall -Wextra)
    # Linked by the C driver, like every other test: the C++ file needs no C++
    # runtime, and gcc's sanitizers in CFLAGS alone then reach the link.
    set_target_properties(sn_cxx_test PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF LINKER_LANGUAGE C)
endif()

# Deployment constants applied to every _test target (a list of NAME=VALUE, empty
# by default), so the suite can run at values other than the defaults: the CI
# `constants` mode sets SN_SEND_QUEUE_MAX, SN_WIRE_MTU, SN_PENDING_SLOTS and
# SHIELDNET_MAX_RESPONSE_BODY. Not applied to sn_short_send_test, which defines
# some of these itself (it never runs at the override). Tests must derive their
# numbers from the constants.
set(SN_TEST_DEPLOYMENT_DEFS "" CACHE STRING "NAME=VALUE deployment constants for every _test target")
if(SN_TEST_DEPLOYMENT_DEFS)
    get_directory_property(SN_ALL_TARGETS BUILDSYSTEM_TARGETS)
    foreach(t ${SN_ALL_TARGETS})
        if(t MATCHES "_test$" AND NOT t STREQUAL "sn_short_send_test")
            target_compile_definitions(${t} PRIVATE ${SN_TEST_DEPLOYMENT_DEFS})
        endif()
    endforeach()
endif()

enable_testing()
add_test(NAME sn_kdf COMMAND sn_kdf_test)
add_test(NAME sn_source COMMAND sn_source_test)
if(NOT WIN32)
    add_test(NAME sn_example_util COMMAND sn_example_util_test)
endif()
add_test(NAME sn_pts COMMAND sn_pts_test)
add_test(NAME sn_os COMMAND sn_os_test)
add_test(NAME sn_os_freertos_100 COMMAND sn_os_freertos_100_test)
add_test(NAME sn_os_freertos_1000 COMMAND sn_os_freertos_1000_test)
add_test(NAME sn_demux COMMAND sn_demux_test)
add_test(NAME sn_device COMMAND sn_device_test)
add_test(NAME sn_finish COMMAND sn_finish_test)
add_test(NAME sn_client_wire COMMAND sn_client_wire_test)
add_test(NAME sn_client_session COMMAND sn_client_session_test)
add_test(NAME sn_client COMMAND sn_client_test)
add_test(NAME sn_client_carry COMMAND sn_client_carry_test)
add_test(NAME sn_client_e2e COMMAND sn_client_e2e_test)
add_test(NAME sn_client_pad COMMAND sn_client_pad_test)
add_test(NAME sn_client_bound COMMAND sn_client_bound_test)
add_test(NAME sn_empty_segment COMMAND sn_empty_segment_test)
add_test(NAME sn_client_e2e_small_queue COMMAND sn_client_e2e_small_queue_test)
add_test(NAME sn_outage COMMAND sn_outage_test)
add_test(NAME sn_outage_dead_link COMMAND sn_outage_dead_link_test)
add_test(NAME sn_agent_dispatch COMMAND sn_agent_dispatch_test)
add_test(NAME sn_app_frame COMMAND sn_app_frame_test)
add_test(NAME sn_command COMMAND sn_command_test)
add_test(NAME sn_ext COMMAND sn_ext_test)
add_test(NAME sn_client_sinks COMMAND sn_client_sinks_test)
add_test(NAME sn_command_pts COMMAND sn_command_pts_test)
add_test(NAME sn_command_log COMMAND sn_command_log_test)
add_test(NAME sn_caps COMMAND sn_caps_test)
add_test(NAME sn_caps_pts COMMAND sn_caps_pts_test)
add_test(NAME sn_replay COMMAND sn_replay_test)
add_test(NAME sn_promote COMMAND sn_promote_test)
add_test(NAME sn_kcp_ack COMMAND sn_kcp_ack_test)
add_test(NAME sn_tick COMMAND sn_tick_test)
add_test(NAME sn_locks COMMAND sn_locks_test)
if(NOT WIN32 AND NOT APPLE)
    add_test(NAME led_device_locks COMMAND led_device_locks_test)
    add_test(NAME sn_host_locks COMMAND sn_host_locks_test)
endif()
add_test(NAME sn_short_send COMMAND sn_short_send_test)
add_test(NAME sn_agent COMMAND sn_agent_test)
add_test(NAME sn_agent_budget COMMAND sn_agent_budget_test)
add_test(NAME sn_agent_budget_early COMMAND sn_agent_budget_early_test)
if(NOT WIN32 AND NOT APPLE)
    add_test(NAME sn_host_app COMMAND sn_host_test app)
    add_test(NAME sn_host_raw COMMAND sn_host_raw_test raw)
    add_test(NAME led_device COMMAND led_device_test)
    set_tests_properties(sn_host_app sn_host_raw led_device PROPERTIES TIMEOUT 120)
endif()
add_test(NAME sn_promote_race COMMAND sn_promote_race_test)
if(SN_TSAN)
    add_test(NAME sn_os_tsan COMMAND sn_os_test_tsan)
    add_test(NAME sn_agent_tsan COMMAND sn_agent_test_tsan)
    add_test(NAME sn_promote_race_tsan COMMAND sn_promote_race_test_tsan)
endif()

# Guards the move of every hand-rolled admission into client_helper.h: a tenth
# hand-rolled FINISH fails here rather than in review.
add_test(NAME no_handrolled_admission
         COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/no_handrolled_admission.cmake)
add_test(NAME no_device_psk
         COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/no_device_psk.cmake)

# The root project as a subdirectory of another.
# Not in a cross build: the consumer would need the same toolchain arguments.
if(NOT CMAKE_CROSSCOMPILING)
    add_test(NAME sn_consumer_targets
             COMMAND ${CMAKE_COMMAND} -DGENERATOR=${CMAKE_GENERATOR} -DCOMPILER=${CMAKE_C_COMPILER}
                     -DC_FLAGS=${CMAKE_C_FLAGS} -DLINKER_FLAGS=${CMAKE_EXE_LINKER_FLAGS}
                     -DWORK=${CMAKE_CURRENT_BINARY_DIR}/consumer_targets
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/consumer_targets.cmake)
endif()

# Compile checks: constants under which a response of SHIELDNET_MAX_RESPONSE_BODY
# cannot be sent must not build (src/sn_agent_dispatch.c asserts it). Each probe
# violates only its own assertion; _ok proves the include paths are right and
# that a small legal configuration still compiles. PASS_REGULAR_EXPRESSION
# ignores the exit status.
set(SN_SYNTAX_INCLUDES -I${SHIELDNET_DIR}/include -I${SHIELDNET_DIR}/include/shieldnet
    -I${SHIELDNET_DIR}/port -I${SHIELDNET_DIR}/vendor)
foreach(d ${SODIUM_INCLUDE_DIRS})
    list(APPEND SN_SYNTAX_INCLUDES -I${d})
endforeach()
add_test(NAME sn_build_response_queue
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSHIELDNET_MAX_RESPONSE_BODY=10672 -DSN_SEND_QUEUE_MAX=4096
                 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_agent_dispatch.c)
set_tests_properties(sn_build_response_queue PROPERTIES
                     PASS_REGULAR_EXPRESSION "SN_SEND_QUEUE_MAX too small for SHIELDNET_MAX_RESPONSE_BODY")
add_test(NAME sn_build_response_fragments
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSN_WIRE_MTU=70 -DSHIELDNET_MAX_RESPONSE_BODY=4204
                 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_agent_dispatch.c)
set_tests_properties(sn_build_response_fragments PROPERTIES
                     PASS_REGULAR_EXPRESSION "128 or more KCP fragments")
add_test(NAME sn_build_response_below_core
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSHIELDNET_MAX_RESPONSE_BODY=512
                 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_agent_dispatch.c)
# GCC prints the apostrophe in the message escaped (core\'s), so match around it.
set_tests_properties(sn_build_response_below_core PROPERTIES
                     PASS_REGULAR_EXPRESSION "below the core.*s largest response")
# The same for a FINISH phase that cannot be used: 0 ends every attempt at the
# first tick (include/shieldnet/sn_client.h); the smallest legal value compiles.
add_test(NAME sn_build_finish_phase_zero
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSN_FINISH_PHASE_MS=0
                 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_client.c)
set_tests_properties(sn_build_finish_phase_zero PROPERTIES
                     PASS_REGULAR_EXPRESSION "SN_FINISH_PHASE_MS must be above 0")
add_test(NAME sn_build_finish_phase_ok
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSN_FINISH_PHASE_MS=1
                 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_client.c)
add_test(NAME sn_build_response_ok
         COMMAND ${CMAKE_C_COMPILER} -std=c11 -fsyntax-only -DSN_SEND_QUEUE_MAX=6144 -DSHIELDNET_MAX_RESPONSE_BODY=1024
                 -DSN_WIRE_MTU=576 ${SN_SYNTAX_INCLUDES} ${SHIELDNET_DIR}/src/sn_agent_dispatch.c)

# Each public header alone. In C it must not redefine `inline` for its includer:
# gcc decides at each optimisation level whether that breaks a file. In C++ it must
# compile. The semicolon of a list in -DFLAGS is escaped.
function(sn_headers_test name compiler language check flags)
    add_test(NAME sn_headers_${name}
             COMMAND ${CMAKE_COMMAND} -DCOMPILER=${compiler} -DFLAGS=${flags}
                     -DLANGUAGE=${language} -DCHECK=${check}
                     -DWORK=${CMAKE_CURRENT_BINARY_DIR}/headers_${name}
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/headers_compile.cmake)
endfunction()
foreach(std c11 c17)
    sn_headers_test(macro_${std} ${CMAKE_C_COMPILER} c macro -std=${std})
    foreach(opt O0 Og O2)
        sn_headers_test(inline_${std}_${opt} ${CMAKE_C_COMPILER} c inline "-std=${std}\;-${opt}")
    endforeach()
endforeach()
if(SN_CXX_LINKS)
    add_test(NAME sn_cxx COMMAND sn_cxx_test)
endif()
if(CMAKE_CXX_COMPILER)
    sn_headers_test(cxx17 ${CMAKE_CXX_COMPILER} c++ parse -std=c++17)
    sn_headers_test(cxx20 ${CMAKE_CXX_COMPILER} c++ parse -std=c++20)
endif()
