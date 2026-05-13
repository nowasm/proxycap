# proxycap — per-process SOCKS5 redirector via WinDivert
#
# Build prerequisites:
#   1. Visual Studio 2022 (or Build Tools) with C++ workload, x64 toolchain
#   2. CMake 3.20+
#   3. WinDivert 2.2.x SDK extracted to third_party/windivert/ so that:
#        third_party/windivert/include/windivert.h
#        third_party/windivert/x64/WinDivert.lib
#        third_party/windivert/x64/WinDivert.dll
#        third_party/windivert/x64/WinDivert64.sys
#      WinDivert official site: https://reqrypt.org/windivert.html
#
# Configure & build (from project root):
#   cmake -S . -B build -A x64
#   cmake --build build --config Release
#
# Run (must be Administrator, WinDivert.dll/sys auto-copied next to the exe):
#   build\Release\proxycap.exe --proxy 1.2.3.4:1080 --launch "C:\path\to\app.exe"

cmake_minimum_required(VERSION 3.20)
project(proxycap LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "proxycap is Windows-only.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "proxycap must be built as x64 (use -A x64).")
endif()

set(WINDIVERT_DIR "${CMAKE_SOURCE_DIR}/third_party/windivert" CACHE PATH "WinDivert SDK root")
if(NOT EXISTS "${WINDIVERT_DIR}/include/windivert.h")
    message(FATAL_ERROR
        "WinDivert SDK not found.\n"
        "Download WinDivert 2.2.x from https://reqrypt.org/windivert.html and extract so that:\n"
        "  ${WINDIVERT_DIR}/include/windivert.h\n"
        "  ${WINDIVERT_DIR}/x64/WinDivert.lib\n"
        "  ${WINDIVERT_DIR}/x64/WinDivert.dll\n"
        "  ${WINDIVERT_DIR}/x64/WinDivert64.sys\n"
        "exist.")
endif()

add_executable(proxycap
    src/main.cpp
    src/launcher.cpp
    src/conntrack.cpp
    src/divert.cpp
    src/socks5.cpp
    src/proxy_server.cpp
    src/dns_proxy.cpp
    src/config.cpp
    proxycap.manifest
)

target_include_directories(proxycap PRIVATE
    "${WINDIVERT_DIR}/include"
    "${CMAKE_SOURCE_DIR}/src"
)

target_link_libraries(proxycap PRIVATE
    "${WINDIVERT_DIR}/x64/WinDivert.lib"
    ws2_32
    iphlpapi
    shell32
    ole32
)

target_compile_definitions(proxycap PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
    UNICODE
    _UNICODE
)

if(MSVC)
    target_compile_options(proxycap PRIVATE /W4 /permissive- /utf-8)
    # Linker auto-emits a UAC manifest fragment with level='asInvoker'; that
    # collides with proxycap.manifest (requireAdministrator) during mt.exe
    # merge. Suppress the linker fragment so our manifest is authoritative.
    target_link_options(proxycap PRIVATE "/MANIFESTUAC:NO")
endif()

# Drop WinDivert runtime files next to the executable so it can load the driver.
add_custom_command(TARGET proxycap POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WINDIVERT_DIR}/x64/WinDivert.dll"
        "$<TARGET_FILE_DIR:proxycap>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WINDIVERT_DIR}/x64/WinDivert64.sys"
        "$<TARGET_FILE_DIR:proxycap>"
)
