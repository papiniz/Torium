cmake_minimum_required(VERSION 3.24)
project(Torium VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /EHsc /utf-8 /permissive-)
    add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

# Vendored single-header dependencies (offline-reproducible)
add_library(torium_third_party INTERFACE)
target_include_directories(torium_third_party INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/third_party")

# WebView2 Native SDK discovery (static loader -> zero external WebView2Loader.dll)
set(WEBVIEW2_SDK_DIR "" CACHE PATH "Path to Microsoft.Web.WebView2 native build dir")
if(NOT WEBVIEW2_SDK_DIR)
    file(GLOB _wv2_candidates "$ENV{USERPROFILE}/.nuget/packages/microsoft.web.webview2/*")
    if(_wv2_candidates)
        list(SORT _wv2_candidates)
        list(GET _wv2_candidates -1 _wv2_latest)
        set(WEBVIEW2_SDK_DIR "${_wv2_latest}/build/native")
    endif()
endif()
if(NOT EXISTS "${WEBVIEW2_SDK_DIR}/include/WebView2.h")
    message(FATAL_ERROR "WebView2 SDK not found. Set -DWEBVIEW2_SDK_DIR=<path>/build/native")
endif()
message(STATUS "Using WebView2 SDK: ${WEBVIEW2_SDK_DIR}")

add_library(webview2_static INTERFACE)
target_include_directories(webview2_static INTERFACE "${WEBVIEW2_SDK_DIR}/include")
if(EXISTS "${WEBVIEW2_SDK_DIR}/x64/WebView2LoaderStatic.lib")
    target_link_libraries(webview2_static INTERFACE "${WEBVIEW2_SDK_DIR}/x64/WebView2LoaderStatic.lib")
else()
    target_link_libraries(webview2_static INTERFACE "${WEBVIEW2_SDK_DIR}/x64/WebView2Loader.dll.lib")
endif()

set(TORIUM_WIN_LIBS
    dbghelp
    tdh
    advapi32
    ws2_32
    psapi
    shell32
    ole32
    oleaut32
    comdlg32
    shlwapi
    version
    dwmapi
    uxtheme
    gdiplus
    user32
    gdi32
)

# Core library shared by GUI, CLI, and unit tests
add_library(torium_core STATIC
    src/common/ErrorDecoder.cpp
    src/common/SystemDoctor.cpp
    src/schema/SchemaRegistry.cpp
    src/tracer/HandleTracker.cpp
    src/tracer/MemoryMap.cpp
    src/tracer/StructDecoder.cpp
    src/tracer/SymbolResolver.cpp
    src/tracer/DebugTracer.cpp
    src/kernel/KernelEtwSession.cpp
    src/kernel/DriverClient.cpp
    src/export/CppReproducer.cpp
    src/export/ReScriptExporter.cpp
    src/export/TraceDiff.cpp
    src/cli/CliRunner.cpp
)
target_include_directories(torium_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/driver"
    "${CMAKE_CURRENT_SOURCE_DIR}/assets"
)
target_link_libraries(torium_core PUBLIC
    torium_third_party
    ${TORIUM_WIN_LIBS}
)

# Main executable: WebView2 Desktop Studio + CLI mode (--cli or subcommands via AttachConsole)
add_executable(Torium WIN32
    src/main.cpp
    src/ui/WebViewHost.cpp
    assets/app.rc
)
target_link_libraries(Torium PRIVATE
    torium_core
    webview2_static
)

# Dedicated console executable for synchronous shell/CI pipelines
add_executable(torium-cli
    src/cli_main.cpp
    assets/app.rc
)
target_link_libraries(torium-cli PRIVATE
    torium_core
)

# Controlled test target for E2E tracing & reproducer verification
add_executable(torium_test_target
    tests/test_target.cpp
)
target_link_libraries(torium_test_target PRIVATE
    advapi32
    ws2_32
)

# RE test target: IAT-less dynamic resolution, direct NT calls, and RWX stub caller
add_executable(torium_re_test_target
    tests/re_target.cpp
)
target_link_libraries(torium_re_test_target PRIVATE
    kernel32
)

# Automated unit tests
add_executable(torium_tests
    tests/unit_tests.cpp
    assets/app.rc
)
target_link_libraries(torium_tests PRIVATE
    torium_core
    torium_third_party
)
