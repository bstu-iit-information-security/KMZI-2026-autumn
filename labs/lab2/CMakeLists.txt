cmake_minimum_required(VERSION 3.16)
project(lab2_kmzi_v10 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_path(GMP_INCLUDE_DIR gmp.h
    PATHS /usr/include /usr/include/x86_64-linux-gnu
    REQUIRED)
find_library(GMP_LIBRARY gmp REQUIRED)
find_library(GMPXX_LIBRARY gmpxx REQUIRED)

add_library(lab2_lib
    src/sha3.cpp
    src/rsa_math.cpp
    src/rsa_crt.cpp
    src/oaep.cpp
)
target_include_directories(lab2_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${GMP_INCLUDE_DIR}
)
target_link_libraries(lab2_lib PUBLIC ${GMPXX_LIBRARY} ${GMP_LIBRARY})
target_compile_options(lab2_lib PRIVATE -Wall -Wextra -O2)

add_executable(lab2 src/main.cpp)
target_link_libraries(lab2 PRIVATE lab2_lib)

add_executable(lab2_tests src/test_lab2.cpp)
target_link_libraries(lab2_tests PRIVATE lab2_lib)
