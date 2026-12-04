# ---------------------------------------------------------------------------
# general project setup
# ---------------------------------------------------------------------------

# declares the oldest CMake version allowed for the project. This particular
# version was selected as it seems to be a safe floor with multiple projects
# using this in practice
cmake_minimum_required(VERSION 3.10)
project(im-system LANGUAGES CXX)

# this is the minimum version for <filesystem>, <random>, <thread>, <chrono>,
# <atomic>, etc. and anymore would likely be additional features that just
# aren't needed. Additionally, if that particular version of C++ is not present
# in the system then loud error.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# the following command tells CMake to write out a file called
# `copmile_command.json` into build directory.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# add library target for CMakeLists to be aware of
add_library(im_common STATIC
    src/net/socket_util.cpp
    src/net/message.cpp
    src/net/codec.cpp
    src/net/channel.cpp
    src/net/handshake.cpp
    src/net/mover.cpp
    src/net/risk.cpp
    src/crypto/crypto.cpp
)
target_include_directories(im_common PUBLIC include)

# only libcrypto is needed (EVP / BIGNUM / HMAC); libssl (tls) is never
# linked, since the spec forbids a ready-made secure transport
find_package(OpenSSL REQUIRED)
target_link_libraries(im_common PUBLIC OpenSSL::Crypto)

# the two programs; both share the framing and socket code in im_common
add_executable(im_server src/server/main.cpp)
target_link_libraries(im_server PRIVATE im_common)

add_executable(im_client src/client/main.cpp)
target_link_libraries(im_client PRIVATE im_common)

# every program uses std::thread, so pthread goes on the shared library
find_package(Threads REQUIRED)
target_link_libraries(im_common PUBLIC Threads::Threads)

# ---------------------------------------------------------------------------
# demo tools: an on-path attacker (replay / modify / inject) and an endpoint
# flooder for the moving-target demo. no extra dependencies, so they are on
# by default; -DIM_BUILD_TOOLS=OFF skips them.
# ---------------------------------------------------------------------------

option(IM_BUILD_TOOLS "Build the demo attack tools" ON)

if(IM_BUILD_TOOLS)
    add_executable(im_mitm src/tools/mitm.cpp)
    target_link_libraries(im_mitm PRIVATE im_common)

    add_executable(im_flood src/tools/flood.cpp)
    target_link_libraries(im_flood PRIVATE im_common)
endif()

# ---------------------------------------------------------------------------
# tests (GoogleTest, fetched at configure time so no system install is
# required). off by default so a fresh, offline build works; turn on with
# -DIM_BUILD_TESTS=ON (needs network access the first time).
# ---------------------------------------------------------------------------

option(IM_BUILD_TESTS "Build unit tests" OFF)

if(IM_BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.zip
    )
    # keeps GoogleTest's own runtime settings from clashing with proj
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()

    add_executable(unit_tests
        tests/test_socket_util.cpp
        tests/test_message.cpp
        tests/test_codec.cpp
        tests/test_crypto.cpp
        tests/test_channel.cpp
        tests/test_handshake.cpp
        tests/test_mover.cpp
        tests/test_risk.cpp
    )
    target_link_libraries(unit_tests PRIVATE im_common GTest::gtest_main)

    include(GoogleTest)
    gtest_discover_tests(unit_tests)
endif()
