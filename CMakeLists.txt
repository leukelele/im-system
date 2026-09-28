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
)
target_include_directories(im_common PUBLIC include)

