cmake_minimum_required(VERSION 3.16)
project(lab3_kmzi_v10 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_path(GMP_INCLUDE_DIR gmp.h
    PATHS /usr/include /usr/include/x86_64-linux-gnu
    REQUIRED)
find_library(GMP_LIBRARY gmp REQUIRED)
find_library(GMPXX_LIBRARY gmpxx REQUIRED)

add_library(lab3_lib
    src/ec_curve.cpp
    src/fault_guard.cpp
    src/protocols.cpp
)
target_include_directories(lab3_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${GMP_INCLUDE_DIR}
)
target_link_libraries(lab3_lib PUBLIC ${GMPXX_LIBRARY} ${GMP_LIBRARY})
target_compile_options(lab3_lib PRIVATE -Wall -Wextra -O2)

add_executable(lab3 src/main.cpp)
target_link_libraries(lab3 PRIVATE lab3_lib)

add_executable(lab3_tests src/test_lab3.cpp)
target_link_libraries(lab3_tests PRIVATE lab3_lib)
