cmake_minimum_required(VERSION 3.18)
project(LabLTE VERSION 1.2.0 LANGUAGES CXX RC)

add_executable(LabLTE WIN32 main.cpp station.cpp local_check.cpp alert_link.cpp pws_selftest.cpp ../LabSIM/card.cpp resources.rc)
target_include_directories(LabLTE PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../shared")
target_compile_features(LabLTE PRIVATE cxx_std_17)
target_compile_definitions(LabLTE PRIVATE UNICODE _UNICODE NOMINMAX WINVER=0x0A00 _WIN32_WINNT=0x0A00
    $<$<COMPILE_LANGUAGE:CXX>:LABLTE_VERSION="${PROJECT_VERSION}">)
target_link_libraries(LabLTE PRIVATE advapi32 bcrypt comctl32 comdlg32 gdi32 iphlpapi ole32 setupapi shell32 uuid winhttp winscard ws2_32)
if(MINGW)
    target_compile_options(LabLTE PRIVATE -Wall -Wextra -Wpedantic)
    target_link_options(LabLTE PRIVATE -municode -static)
endif()
