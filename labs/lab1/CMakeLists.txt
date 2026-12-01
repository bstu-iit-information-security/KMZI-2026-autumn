cmake_minimum_required(VERSION 3.16)
project(lab1_kmzi_v10 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(lab1_lib
    src/galois.cpp
    src/belt.cpp
    src/gcm.cpp
)
target_include_directories(lab1_lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(lab1_lib PRIVATE -Wall -Wextra -O2)

add_executable(lab1 src/main.cpp)
target_link_libraries(lab1 PRIVATE lab1_lib)

add_executable(lab1_tests src/test_lab1.cpp)
target_link_libraries(lab1_tests PRIVATE lab1_lib)
