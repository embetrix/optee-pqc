cmake_minimum_required(VERSION 3.22)
project(optee_pqc VERSION 0.2.0 LANGUAGES C)

option(PQC_BUILD_TA "Build the ARM32 or ARM64 OP-TEE TA using its own devkit" OFF)
option(PQC_BUILD_CLIENT "Build the Linux libteec client" OFF)
option(PQC_BUILD_TESTS "Build target-side API tests and benchmarks" OFF)
option(PQC_LEANCRYPTO_ASM "Enable Leancrypto AArch64 assembly/NEON (requires TA float support)" OFF)
set(PQC_MAX_CHUNK_SIZE "16384" CACHE STRING "Maximum multipart ML-DSA chunk size in bytes (1-65536)")
set(PQC_TA_DEV_KIT "" CACHE PATH "Matching OP-TEE export-ta_arm32 or export-ta_arm64 directory")
set(PQC_TA_CROSS_COMPILE "" CACHE STRING "TA compiler prefix (empty selects from devkit architecture)")
set(PQC_TEEC_ROOT "" CACHE PATH "libteec installation prefix for the Linux target")
set(PQC_TA_INSTALL_DIR "lib/optee_armtz" CACHE STRING "TA install directory (absolute or relative to prefix)")

include(GNUInstallDirs)

if(NOT PQC_MAX_CHUNK_SIZE MATCHES "^[1-9][0-9]*$" OR PQC_MAX_CHUNK_SIZE GREATER 65536)
    message(FATAL_ERROR "PQC_MAX_CHUNK_SIZE must be an integer from 1 to 65536")
endif()
configure_file(include/pqc_config.h.in generated/pqc_config.h @ONLY)

if(PQC_BUILD_TESTS AND NOT PQC_BUILD_CLIENT)
    message(FATAL_ERROR "PQC_BUILD_TESTS requires PQC_BUILD_CLIENT=ON")
endif()

if(PQC_BUILD_TA)
    if(NOT EXISTS "${PQC_TA_DEV_KIT}/mk/ta_dev_kit.mk")
        message(FATAL_ERROR "Set PQC_TA_DEV_KIT to the matching export-ta_arm32 or export-ta_arm64 directory")
    endif()
    file(STRINGS "${PQC_TA_DEV_KIT}/mk/conf.mk" PQC_TA_SM REGEX "^sm[ \t]*:=[ \t]*ta_arm(32|64)[ \t]*$")
    if(PQC_TA_SM MATCHES "ta_arm64")
        set(PQC_TA_DEFAULT_PREFIX "aarch64-linux-gnu-")
    elseif(PQC_TA_SM MATCHES "ta_arm32")
        if(PQC_LEANCRYPTO_ASM)
            message(FATAL_ERROR "PQC_LEANCRYPTO_ASM requires an ARM64 TA devkit")
        endif()
        set(PQC_TA_DEFAULT_PREFIX "arm-linux-gnueabihf-")
    else()
        message(FATAL_ERROR "Unsupported TA architecture in devkit mk/conf.mk")
    endif()
    set(PQC_TA_PREFIX "${PQC_TA_CROSS_COMPILE}")
    if(NOT PQC_TA_PREFIX)
        set(PQC_TA_PREFIX "${PQC_TA_DEFAULT_PREFIX}")
    endif()
    find_program(PQC_MAKE make REQUIRED)
    add_custom_target(pqc-ta ALL
        COMMAND "${PQC_MAKE}" -C "${CMAKE_CURRENT_SOURCE_DIR}/ta"
            "TA_DEV_KIT_DIR=${PQC_TA_DEV_KIT}"
            "CROSS_COMPILE=${PQC_TA_PREFIX}"
            "PQC_LEANCRYPTO_ASM=$<BOOL:${PQC_LEANCRYPTO_ASM}>"
            "PQC_MAX_CHUNK_SIZE=${PQC_MAX_CHUNK_SIZE}"
            "O=${CMAKE_CURRENT_BINARY_DIR}/ta"
        BYPRODUCTS
            "${CMAKE_CURRENT_BINARY_DIR}/ta/leancrypto/libleancrypto-optee.a"
            "${CMAKE_CURRENT_BINARY_DIR}/ta/7b1e6f40-9c32-4da8-a567-71930c4e82b6.ta"
        VERBATIM)
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/ta/7b1e6f40-9c32-4da8-a567-71930c4e82b6.ta"
        DESTINATION "${PQC_TA_INSTALL_DIR}")
endif()

if(PQC_BUILD_CLIENT)
    find_path(PQC_TEEC_INCLUDE tee_client_api.h HINTS "${PQC_TEEC_ROOT}/include" REQUIRED)
    find_library(PQC_TEEC_LIBRARY teec HINTS "${PQC_TEEC_ROOT}/lib" REQUIRED)
    add_library(pqc_tz_client_lib STATIC client/pqc_tz_client.c)
    target_include_directories(pqc_tz_client_lib PUBLIC "${CMAKE_CURRENT_BINARY_DIR}/generated" include client "${PQC_TEEC_INCLUDE}")
    target_link_libraries(pqc_tz_client_lib PUBLIC "${PQC_TEEC_LIBRARY}")
    target_compile_options(pqc_tz_client_lib PRIVATE -Wall -Wextra -Werror)
    add_executable(pqc_tz_client client/main.c)
    # Allow message files >= 2 GiB on 32-bit libc builds.
    target_compile_definitions(pqc_tz_client PRIVATE _FILE_OFFSET_BITS=64)
    target_link_libraries(pqc_tz_client PRIVATE pqc_tz_client_lib)
    target_compile_options(pqc_tz_client PRIVATE -Wall -Wextra -Werror)
    if(PQC_BUILD_TESTS)
        # Record the runner's build, without claiming it identifies the deployed TA.
        set(PQC_REVISION "unknown")
        set(PQC_LEANCRYPTO_REVISION "unknown")
        find_package(Git QUIET)
        if(GIT_FOUND)
            execute_process(COMMAND "${GIT_EXECUTABLE}" describe --always --dirty
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
                OUTPUT_VARIABLE PQC_REVISION OUTPUT_STRIP_TRAILING_WHITESPACE)
            execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse HEAD
                WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/external/leancrypto"
                OUTPUT_VARIABLE PQC_LEANCRYPTO_REVISION OUTPUT_STRIP_TRAILING_WHITESPACE)
        endif()
        string(TOUPPER "${CMAKE_BUILD_TYPE}" PQC_BUILD_TYPE_UPPER)
        set(PQC_BENCH_FLAGS "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${PQC_BUILD_TYPE_UPPER}}")
        string(REPLACE "\\" "\\\\" PQC_BENCH_FLAGS "${PQC_BENCH_FLAGS}")
        string(REPLACE "\"" "\\\"" PQC_BENCH_FLAGS "${PQC_BENCH_FLAGS}")
        string(REPLACE "\n" "\\n" PQC_BENCH_FLAGS "${PQC_BENCH_FLAGS}")
        configure_file(tests/bench_build.h.in generated/bench_build.h @ONLY)
        add_executable(pqc_tz_test tests/test.c tests/multipart.c)
        add_executable(pqc_tz_bench tests/bench.c)
        foreach(target pqc_tz_test pqc_tz_bench)
            target_link_libraries(${target} PRIVATE pqc_tz_client_lib)
            target_compile_options(${target} PRIVATE -Wall -Wextra -Werror)
        endforeach()
        target_link_libraries(pqc_tz_bench PRIVATE m)
        install(TARGETS pqc_tz_test pqc_tz_bench RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
        install(PROGRAMS tests/pqc-tz-cli-test.sh tests/pqc-tz-test.sh
            DESTINATION "${CMAKE_INSTALL_BINDIR}")
    endif()
    install(TARGETS pqc_tz_client pqc_tz_client_lib
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    install(FILES client/pqc_tz_client.h include/pqc_algorithms.h include/pqc_protocol.h
        "${CMAKE_CURRENT_BINARY_DIR}/generated/pqc_config.h"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/optee-pqc")
endif()
