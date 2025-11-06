cmake_minimum_required(VERSION 3.30)

project(mmLoader VERSION 1.0 LANGUAGES C CXX)

add_executable(mmloader-shellcode-generator
    mmloader-shellcode-generator.c
    mmloader.h
    mmloader.c
)

target_link_libraries(mmloader-shellcode-generator PRIVATE
    Shlwapi
)

# remove /RTC* from compile flags
foreach(flag_var
    CMAKE_CXX_FLAGS
    CMAKE_CXX_FLAGS_DEBUG
    CMAKE_CXX_FLAGS_RELEASE
    CMAKE_C_FLAGS
    CMAKE_C_FLAGS_DEBUG
    CMAKE_C_FLAGS_RELEASE
)
    STRING(REGEX REPLACE "/RTC[^ ]*" "" ${flag_var} "${${flag_var}}")
endforeach(flag_var)

# enable function ordering
target_compile_options(mmloader-shellcode-generator PRIVATE
    /Gy /Od /Zc:inline- /Zi /Ob0 /GS-
)

if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(mmLoaderThreadName "mmLoaderThread")
else()
    set(mmLoaderThreadName "mmLoaderThread@4")
endif()

configure_file(
    functionorder.in
    functionorder
    @ONLY
)

target_link_options(mmloader-shellcode-generator PRIVATE
    /OPT:NOREF
    /OPT:NOICF
    /INCREMENTAL:NO
    /ORDER:@${CMAKE_CURRENT_BINARY_DIR}/functionorder
    /SUBSYSTEM:WINDOWS
)

add_custom_command(OUTPUT test.h
    COMMAND $<TARGET_FILE:mmloader-shellcode-generator>
    COMMAND ${CMAKE_COMMAND} -E touch test.h
    DEPENDS mmloader-shellcode-generator
)

add_library(testDll SHARED testDll.cpp )

add_executable(test test.cpp test.h)

target_include_directories(test PRIVATE ${CMAKE_CURRENT_BINARY_DIR})