cmake_minimum_required(VERSION 3.24)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
project(OsmoCBCWindows VERSION 0.1.0 LANGUAGES C CXX)

if(NOT WIN32)
    message(FATAL_ERROR "This port targets Windows.")
endif()

include(FetchContent)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZLIB_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_BROTLI_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(HTTPLIB_USE_ZSTD_IF_AVAILABLE OFF CACHE BOOL "" FORCE)
set(sctp_build_programs OFF CACHE BOOL "" FORCE)
set(sctp_werror OFF CACHE BOOL "" FORCE)
set(sctp_debug OFF CACHE BOOL "" FORCE)

FetchContent_Declare(json
    URL https://codeload.github.com/nlohmann/json/tar.gz/refs/tags/v3.12.0
    URL_HASH SHA256=4b92eb0c06d10683f7447ce9406cb97cd4b453be18d7279320f7b2f025c10187)
FetchContent_Declare(httplib
    URL https://codeload.github.com/yhirose/cpp-httplib/tar.gz/refs/tags/v0.59.0
    URL_HASH SHA256=7c8cc7df044abb837d75f7c1e56333305acb40335c3788b8f5fbf5927e63e148)
FetchContent_Declare(usrsctp
    URL https://codeload.github.com/sctplab/usrsctp/tar.gz/refs/tags/0.9.5.0
    URL_HASH SHA256=260107caf318650a57a8caa593550e39bca6943e93f970c80d6c17e59d62cd92)
FetchContent_MakeAvailable(json httplib usrsctp)

# usrsctp 0.9.5.0 skips Windows loopback while enumerating interfaces.
# Build a patched copy in the build tree so 127.0.0.1 and ::1 are valid bind addresses.
file(READ "${usrsctp_SOURCE_DIR}/usrsctplib/netinet/sctp_bsd_addr.c" sctp_address_source)
string(REPLACE "pAdapt->IfType == IF_TYPE_ETHERNET_CSMACD)"
    "pAdapt->IfType == IF_TYPE_ETHERNET_CSMACD || pAdapt->IfType == IF_TYPE_SOFTWARE_LOOPBACK)"
    sctp_address_source "${sctp_address_source}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/sctp_bsd_addr.c" CONTENT "${sctp_address_source}" @ONLY)
get_target_property(sctp_sources usrsctp SOURCES)
list(REMOVE_ITEM sctp_sources "netinet/sctp_bsd_addr.c")

# Limit the actual Winsock binds for loopback deployments. Binding the SCTP
# association to loopback alone leaves the underlying UDP sockets on all interfaces.
file(READ "${usrsctp_SOURCE_DIR}/usrsctplib/user_recv_thread.c" sctp_transport_source)
string(REPLACE "void\nrecv_thread_init(void)"
    "static int osmo_sctp_loopback;\nstatic int osmo_sctp_udp_only;\n
void osmo_sctp_configure_transport(int loopback, int udp_only)
{
    osmo_sctp_loopback = loopback;
    osmo_sctp_udp_only = udp_only;
}\n\nvoid\nrecv_thread_init(void)"
    sctp_transport_source "${sctp_transport_source}")
foreach(socket_name userspace_rawsctp userspace_rawsctp6)
    string(REPLACE "if (SCTP_BASE_VAR(${socket_name}) == -1)"
        "if (!osmo_sctp_udp_only && SCTP_BASE_VAR(${socket_name}) == -1)"
        sctp_transport_source "${sctp_transport_source}")
endforeach()
string(REPLACE "addr_ipv4.sin_addr.s_addr = htonl(INADDR_ANY);"
    "addr_ipv4.sin_addr.s_addr = htonl(osmo_sctp_loopback ? INADDR_LOOPBACK : INADDR_ANY);"
    sctp_transport_source "${sctp_transport_source}")
string(REPLACE "addr_ipv6.sin6_addr        = in6addr_any;"
    "addr_ipv6.sin6_addr        = osmo_sctp_loopback ? in6addr_loopback : in6addr_any;"
    sctp_transport_source "${sctp_transport_source}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/user_recv_thread.c" CONTENT "${sctp_transport_source}" @ONLY)
list(REMOVE_ITEM sctp_sources "user_recv_thread.c")
set_property(TARGET usrsctp PROPERTY SOURCES "${sctp_sources}")
target_sources(usrsctp PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/sctp_bsd_addr.c"
    "${CMAKE_CURRENT_BINARY_DIR}/user_recv_thread.c")

add_library(cbc-core STATIC src/message.cpp src/protocol.cpp src/config.cpp src/transport.cpp src/service.cpp)
target_include_directories(cbc-core PUBLIC src)
target_compile_features(cbc-core PUBLIC cxx_std_20)
target_compile_definitions(cbc-core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
target_link_libraries(cbc-core PUBLIC nlohmann_json::nlohmann_json PRIVATE usrsctp ws2_32 iphlpapi)

add_executable(osmo-cbc src/main.cpp src/dashboard.cpp src/alert_link.cpp)
target_include_directories(osmo-cbc PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../shared")
target_link_libraries(osmo-cbc PRIVATE cbc-core httplib::httplib bcrypt shell32 user32 ws2_32)
if(MSVC)
    foreach(target cbc-core osmo-cbc)
        target_compile_options(${target} PRIVATE /W4 /utf-8 /permissive- /Zc:__cplusplus)
    endforeach()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(cbc-tests tests/cbc_tests.cpp)
    target_link_libraries(cbc-tests PRIVATE cbc-core ws2_32)
    if(MSVC)
        target_compile_options(cbc-tests PRIVATE /W4 /utf-8 /permissive- /Zc:__cplusplus)
    endif()
    add_test(NAME protocol-and-config COMMAND cbc-tests)
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME pws-simulation-no-rf COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/pws_simulator.py)
        set_tests_properties(pws-simulation-no-rf PROPERTIES TIMEOUT 10)
        add_test(NAME pws-scenarios-no-rf COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/pws_scenario_test.py)
        set_tests_properties(pws-scenarios-no-rf PROPERTIES TIMEOUT 10)
        add_test(NAME pws-guarded-no-rf COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/pws_offline_runner.py)
        set_tests_properties(pws-guarded-no-rf PROPERTIES TIMEOUT 10)
        add_test(NAME windows-integration COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.py
            $<TARGET_FILE:osmo-cbc> $<TARGET_FILE:cbc-tests>)
        set_tests_properties(windows-integration PROPERTIES TIMEOUT 60)
    endif()
endif()

configure_file(osmo-cbc.cfg osmo-cbc.cfg COPYONLY)
install(TARGETS osmo-cbc RUNTIME DESTINATION . COMPONENT Runtime)
install(FILES osmo-cbc.cfg COPYING README.md DESTINATION . COMPONENT Runtime)
install(FILES "${json_SOURCE_DIR}/LICENSE.MIT" DESTINATION licenses RENAME nlohmann-json.txt COMPONENT Runtime)
install(FILES "${httplib_SOURCE_DIR}/LICENSE" DESTINATION licenses RENAME cpp-httplib.txt COMPONENT Runtime)
install(FILES "${usrsctp_SOURCE_DIR}/LICENSE.md" DESTINATION licenses RENAME usrsctp.md COMPONENT Runtime)
