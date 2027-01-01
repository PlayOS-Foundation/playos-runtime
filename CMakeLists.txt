cmake_minimum_required(VERSION 3.10)
project(playos-runtime C)
# Protocol-only package after S2.5-T1 IPC unification.
# Canonical IPC C sources live in playos-refdistro/src/playos-init/ipc/

set(CMAKE_C_STANDARD 99)

# ── Path to IPC sources (from playos-refdistro) ─────────────
set(PLAYOS_IPC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../playos-refdistro/src/playos-init/ipc"
    CACHE PATH "Path to IPC framing sources (ipc.h, ipc_framing.c, ipc_client.c)")

# ── Trusted Control IPC Client Library ──────────────────────
# Only linked by trusted system components (shell, overlay).
# Never exposed to games.

add_library(playos-trusted STATIC
    src/trusted_control.c
    ${PLAYOS_IPC_DIR}/ipc_framing.c
    ${PLAYOS_IPC_DIR}/ipc_client.c
)

target_include_directories(playos-trusted PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${PLAYOS_IPC_DIR}
)

target_compile_definitions(playos-trusted PRIVATE
    _POSIX_C_SOURCE=200809L
    _DEFAULT_SOURCE
)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(playos-trusted PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# ── Shared durable store (Sprint 102) ───────────────────────
add_library(playos-store STATIC
    src/store.c
)
target_include_directories(playos-store PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_definitions(playos-store PRIVATE
    _POSIX_C_SOURCE=200809L
    _DEFAULT_SOURCE
)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(playos-store PRIVATE -Wall -Wextra)
endif()

# ── Shared package/catalog verification (Sprint 24) ─────────
add_library(playos-verify STATIC
    src/verify.c
    src/verify_sha256.c
    src/verify_sha512.c
    src/verify_ed25519.c
)
target_include_directories(playos-verify PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_include_directories(playos-verify PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_compile_definitions(playos-verify PRIVATE
    _POSIX_C_SOURCE=200809L
    _DEFAULT_SOURCE
)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(playos-verify PRIVATE -Wall -Wextra)
endif()

# ── Installation ─────────────────────────────────────────────
install(
    DIRECTORY protocols/
    DESTINATION share/playos/protocols
    FILES_MATCHING PATTERN "*.xml"
)

install(
    DIRECTORY include/playos-runtime/
    DESTINATION include/playos-runtime
    FILES_MATCHING PATTERN "*.h"
)

install(TARGETS playos-trusted playos-store playos-verify
    ARCHIVE DESTINATION lib
)

# ── Tests ─────────────────────────────────────────────────────

option(BUILD_TESTS "Build host tests" ON)

if(BUILD_TESTS)
    enable_testing()

    # S12-T6: trusted control-socket ownership + peer policy.
    add_executable(test-trusted-control
        tests/test_trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_server.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
    )
    target_include_directories(test-trusted-control PRIVATE ${PLAYOS_IPC_DIR})
    target_compile_definitions(test-trusted-control PRIVATE _GNU_SOURCE)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-trusted-control PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME trusted-control COMMAND test-trusted-control)

    # Sprint 21: profile control-socket wrappers against a fake server.
    add_executable(test-profile-client
        tests/test_profile_client.c
        src/trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
        ${PLAYOS_IPC_DIR}/ipc_client.c
    )
    target_include_directories(test-profile-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PLAYOS_IPC_DIR}
    )
    target_compile_definitions(test-profile-client PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        CONTROL_SOCK_PATH=\"/tmp/playos-profile-test.sock\"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-profile-client PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME profile-client COMMAND test-profile-client)

    # Sprint 98: SetHardwarePolicy client wrapper against a fake server.
    add_executable(test-hwpolicy-client
        tests/test_hwpolicy_client.c
        src/trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
        ${PLAYOS_IPC_DIR}/ipc_client.c
    )
    target_include_directories(test-hwpolicy-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PLAYOS_IPC_DIR}
    )
    target_compile_definitions(test-hwpolicy-client PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        CONTROL_SOCK_PATH=\"/tmp/playos-hwpolicy-test.sock\"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-hwpolicy-client PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME hwpolicy-client COMMAND test-hwpolicy-client)

    # Sprint 140: EjectRemovable client wrapper against a fake server.
    add_executable(test-eject-removable-client
        tests/test_eject_removable_client.c
        src/trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
        ${PLAYOS_IPC_DIR}/ipc_client.c
    )
    target_include_directories(test-eject-removable-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PLAYOS_IPC_DIR}
    )
    target_compile_definitions(test-eject-removable-client PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        CONTROL_SOCK_PATH=\"/tmp/playos-eject-test.sock\"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-eject-removable-client PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME eject-removable-client COMMAND test-eject-removable-client)

    # Sprint 114: Dev* companion client wrappers against a fake server.
    add_executable(test-dev-client
        tests/test_dev_client.c
        src/trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
        ${PLAYOS_IPC_DIR}/ipc_client.c
    )
    target_include_directories(test-dev-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PLAYOS_IPC_DIR}
    )
    target_compile_definitions(test-dev-client PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        CONTROL_SOCK_PATH=\"/tmp/playos-dev-test.sock\"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-dev-client PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME dev-client COMMAND test-dev-client)

    # Sprint 99: Bt* bridge client wrappers against a fake server.
    add_executable(test-bt-client
        tests/test_bt_client.c
        src/trusted_control.c
        ${PLAYOS_IPC_DIR}/ipc_framing.c
        ${PLAYOS_IPC_DIR}/ipc_client.c
    )
    target_include_directories(test-bt-client PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PLAYOS_IPC_DIR}
    )
    target_compile_definitions(test-bt-client PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        CONTROL_SOCK_PATH=\"/tmp/playos-bt-test.sock\"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-bt-client PRIVATE -Wall -Wextra -Wno-unused-parameter)
    endif()
    add_test(NAME bt-client COMMAND test-bt-client)

    add_executable(test-store
        tests/test_store.c
        src/store.c
    )
    target_include_directories(test-store PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(test-store PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        _GNU_SOURCE
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-store PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME store COMMAND test-store)

    # Sprint 24: package/catalog/entitlement verification.
    add_executable(test-verify tests/test_verify.c)
    target_link_libraries(test-verify PRIVATE playos-verify)
    target_compile_definitions(test-verify PRIVATE
        _POSIX_C_SOURCE=200809L
        _DEFAULT_SOURCE
        VERIFY_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures"
    )
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test-verify PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME verify COMMAND test-verify)
endif()
