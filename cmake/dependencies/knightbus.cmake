# The importer is currently available only on Windows x64. Other targets can
# build the stream lifecycle and its tests without building an SDK.
if(NOT WIN32 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$")
    return()
endif()

option(SUNSHINE_KNIGHTBUS "Build and package the KnightBus USB importer" ON)
set(SUNSHINE_KNIGHTBUS_PACKAGE "" CACHE PATH "Use an extracted Windows x64 KnightBus SDK instead of building it")
if(NOT SUNSHINE_KNIGHTBUS)
    return()
endif()

if(SUNSHINE_KNIGHTBUS_PACKAGE)
    set(knightbus_sdk_SOURCE_DIR "${SUNSHINE_KNIGHTBUS_PACKAGE}")
else()
    include(FetchContent)
    # The released SDK predates in-process activities. Use the same pinned
    # source for the runtime, headers and redistribution notices.
    set(knightbus_revision 2436e7b378ed44127c6750aeec3c1c4a7fc5774d)
    set(knightbus_sdk_SOURCE_DIR "${CMAKE_BINARY_DIR}/_deps/kb-${knightbus_revision}")
    if(NOT EXISTS "${knightbus_sdk_SOURCE_DIR}/release.json")
        FetchContent_Declare(knightbus_source
            GIT_REPOSITORY https://github.com/marcosmmb/knightbus.git
            GIT_TAG "${knightbus_revision}"
            GIT_SUBMODULES "")
        FetchContent_MakeAvailable(knightbus_source)
        find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
        execute_process(
            COMMAND "${Python3_EXECUTABLE}" tools/release.py --component sdk
                --target-dir "${CMAKE_BINARY_DIR}/_deps/kb-target" --output "${knightbus_sdk_SOURCE_DIR}"
            WORKING_DIRECTORY "${knightbus_source_SOURCE_DIR}"
            COMMAND_ERROR_IS_FATAL ANY)
    endif()
endif()

file(READ "${knightbus_sdk_SOURCE_DIR}/release.json" knightbus_manifest)
if(NOT SUNSHINE_KNIGHTBUS_PACKAGE)
    string(JSON knightbus_commit GET "${knightbus_manifest}" source_commit)
    if(NOT knightbus_commit STREQUAL knightbus_revision)
        message(FATAL_ERROR "Unexpected KnightBus SDK revision")
    endif()
endif()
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
