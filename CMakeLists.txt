# ===================== CMakeLists.txt =====================
cmake_minimum_required(VERSION 3.16)
project(deccoder VERSION 2.4.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if (MSVC)
    add_compile_options(/utf-8)
endif()

add_executable(deccoder
    src/main.cpp
    src/crypto.cpp
    src/compress.cpp
    src/json.cpp
    src/decfile.cpp
    src/util.cpp
)
install(TARGETS deccoder DESTINATION bin)

# ---- man page ----
# 只在类 Unix 系统上安装；Windows 不需要。
if (NOT WIN32)
    find_program(MANDOC_EXECUTABLE mandoc)
    if (MANDOC_EXECUTABLE)
        # mandoc 可以直接把 roff 源压成 gzip 的 man page
        add_custom_command(
            OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/deccoder.1.gz"
            COMMAND "${MANDOC_EXECUTABLE}" -T lint
                    "${CMAKE_CURRENT_SOURCE_DIR}/deccoder.1"
                    | gzip -9 > "${CMAKE_CURRENT_BINARY_DIR}/deccoder.1.gz"
            DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/deccoder.1"
            COMMENT "Generating compressed man page"
            VERBATIM
        )
        add_custom_target(manpage ALL DEPENDS "${CMAKE_CURRENT_BINARY_DIR}/deccoder.1.gz")
        install(FILES "${CMAKE_CURRENT_BINARY_DIR}/deccoder.1.gz"
                DESTINATION share/man/man1)
    else()
        install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/deccoder.1"
                DESTINATION share/man/man1)
    endif()
endif()

