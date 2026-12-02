# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# A program that embeds the library with add_subdirectory, with tests of its own
# (consumer_targets.cmake configures it).
cmake_minimum_required(VERSION 3.13)
project(sn_consumer C)
enable_testing()
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../../.. shieldnet)
add_executable(consumer consumer.c)
target_link_libraries(consumer PRIVATE shieldnet_client)
add_test(NAME consumer COMMAND consumer)
