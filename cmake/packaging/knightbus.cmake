# The SDK client loads its private DLL from the same location in build and
# install trees. The shared service and native drivers are installed separately.
if(TARGET knightbus_sdk)
    set(knightbus_runtime "${knightbus_sdk_SOURCE_DIR}/lib/knightbus.dll")
    set(knightbus_destination "tools/knightbus")
    configure_file("${knightbus_runtime}" "${CMAKE_BINARY_DIR}/${knightbus_destination}/knightbus.dll" COPYONLY)
    install(FILES
            "${knightbus_runtime}"
            "${knightbus_sdk_SOURCE_DIR}/LICENSE"
            "${knightbus_sdk_SOURCE_DIR}/THIRD-PARTY-NOTICES.txt"
            "${knightbus_sdk_SOURCE_DIR}/release.json"
            DESTINATION "${knightbus_destination}" COMPONENT application)
    install(DIRECTORY "${knightbus_sdk_SOURCE_DIR}/licenses"
            DESTINATION "${knightbus_destination}" COMPONENT application)
    install(DIRECTORY "${knightbus_sdk_SOURCE_DIR}/sources"
            DESTINATION "${knightbus_destination}" COMPONENT application OPTIONAL)
endif()
