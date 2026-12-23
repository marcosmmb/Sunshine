# The importer is currently available only on Windows x64. Other targets can
# build the stream lifecycle and its tests without downloading an SDK.
if(NOT WIN32 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$")
    return()
endif()

option(SUNSHINE_KNIGHTBUS "Build and package the KnightBus USB importer" ON)
set(SUNSHINE_KNIGHTBUS_PACKAGE "" CACHE PATH "Use an extracted Windows x64 KnightBus SDK instead of downloading it")
if(NOT SUNSHINE_KNIGHTBUS)
    return()
endif()

if(SUNSHINE_KNIGHTBUS_PACKAGE)
    set(knightbus_sdk_SOURCE_DIR "${SUNSHINE_KNIGHTBUS_PACKAGE}")
else()
    include(FetchContent)
    set(knightbus_version v0.2.0-rc.1)
    FetchContent_Declare(knightbus_sdk
        URL "https://github.com/marcosmmb/knightbus/releases/download/${knightbus_version}/knightbus-sdk-windows-x64.zip"
        URL_HASH SHA256=36492e6c161cb630a80134401162ddde62ed18730e88c7cc9275603091388e24
        TLS_VERIFY ON
        # ZIP timestamps are UTC but may be interpreted as local times in the
        # future, causing Ninja to regenerate forever for configure_file inputs.
        DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
    FetchContent_MakeAvailable(knightbus_sdk)
endif()

file(READ "${knightbus_sdk_SOURCE_DIR}/release.json" knightbus_manifest)
string(JSON knightbus_component GET "${knightbus_manifest}" component)
string(JSON knightbus_target GET "${knightbus_manifest}" target)
if(NOT knightbus_component STREQUAL "sdk" OR NOT knightbus_target STREQUAL "x86_64-pc-windows-msvc")
    message(FATAL_ERROR "Expected a KnightBus Windows x64 SDK")
endif()
file(STRINGS "${knightbus_sdk_SOURCE_DIR}/SHA256SUMS" knightbus_checksums)
foreach(file include/knightbus.h include/knightbus.hpp lib/knightbus.dll)
    file(SHA256 "${knightbus_sdk_SOURCE_DIR}/${file}" checksum)
    if(NOT "${checksum}  ${file}" IN_LIST knightbus_checksums)
        message(FATAL_ERROR "KnightBus SDK checksum mismatch: ${file}")
    endif()
endforeach()

add_library(knightbus_sdk INTERFACE)
target_include_directories(knightbus_sdk SYSTEM INTERFACE "${knightbus_sdk_SOURCE_DIR}/include")
target_compile_definitions(knightbus_sdk INTERFACE SUNSHINE_KNIGHTBUS)
list(APPEND SUNSHINE_EXTERNAL_LIBRARIES knightbus_sdk)
