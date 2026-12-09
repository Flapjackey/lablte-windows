# SPDX-License-Identifier: AGPL-3.0-or-later

set(common_dir "${PROJECT_SOURCE_DIR}/lib/src/common")
set(asn1_dir "${PROJECT_SOURCE_DIR}/lib/src/asn1")
set(common_tests "${PROJECT_SOURCE_DIR}/lib/test/common")

add_library(srsepc_components STATIC
  "${common_dir}/backtrace.c"
  "${common_dir}/buffer_pool.cc"
  "${common_dir}/byte_buffer.cc"
  "${common_dir}/crash_handler.cc"
  "${common_dir}/liblte_security.cc"
  "${common_dir}/s3g.cc"
  "${common_dir}/security.cc"
  "${common_dir}/standard_streams.cc"
  "${common_dir}/zuc.cc"
  "${asn1_dir}/liblte_common.cc"
  "${asn1_dir}/liblte_mme.cc")
target_include_directories(srsepc_components PUBLIC ${SEC_INCLUDE_DIRS})
target_link_libraries(srsepc_components PUBLIC srsran_phy srslog ${SEC_LIBRARIES})
if(WIN32)
  target_link_libraries(srsepc_components PUBLIC ws2_32)
endif()

add_subdirectory(../src/hss hss)

add_executable(epc_hss_test hss_test.cc)
target_include_directories(epc_hss_test PRIVATE "${PROJECT_SOURCE_DIR}")
target_link_libraries(epc_hss_test PRIVATE srsepc_hss)
add_test(NAME epc_hss_test COMMAND epc_hss_test)

add_executable(epc_sms_codec_test sms_codec_test.cc ../src/mme/sms_codec.cc)
target_include_directories(epc_sms_codec_test PRIVATE "${PROJECT_SOURCE_DIR}")
add_test(NAME epc_sms_codec_test COMMAND epc_sms_codec_test)

foreach(test IN ITEMS test_f12345 test_security_kdf test_eia1 test_eia3 test_eea1 test_eea2 test_eea3)
  add_executable(epc_${test} "${common_tests}/${test}.cc")
  target_link_libraries(epc_${test} PRIVATE srsepc_components)
  add_test(NAME epc_${test} COMMAND epc_${test})
endforeach()

add_executable(epc_nas_codec_test "${PROJECT_SOURCE_DIR}/lib/test/asn1/srsran_asn1_nas_test.cc")
target_link_libraries(epc_nas_codec_test PRIVATE srsepc_components)
add_test(NAME epc_nas_codec_test COMMAND epc_nas_codec_test)

add_library(srsepc_s1ap_codec STATIC "${asn1_dir}/s1ap.cc" "${asn1_dir}/asn1_utils.cc")
target_link_libraries(srsepc_s1ap_codec PUBLIC srsepc_components)
target_compile_options(srsepc_s1ap_codec PRIVATE -Os)
add_executable(epc_s1ap_codec_test "${PROJECT_SOURCE_DIR}/lib/test/asn1/s1ap_test.cc")
target_link_libraries(epc_s1ap_codec_test PRIVATE srsepc_s1ap_codec)
add_test(NAME epc_s1ap_codec_test COMMAND epc_s1ap_codec_test)

add_executable(epc_nas_timer_test nas_timer_test.cc)
target_include_directories(epc_nas_timer_test PRIVATE "${PROJECT_SOURCE_DIR}")
target_link_libraries(epc_nas_timer_test PRIVATE srsepc_components)
add_test(NAME epc_nas_timer_test COMMAND epc_nas_timer_test)

if(WIN32)
  find_path(USRSCTP_INCLUDE_DIR NAMES usrsctp.h HINTS "${SEC_INCLUDE_DIRS}")
  find_library(USRSCTP_LIBRARY NAMES usrsctp HINTS "${SEC_INCLUDE_DIRS}/../lib")
  if(NOT USRSCTP_INCLUDE_DIR OR NOT USRSCTP_LIBRARY)
    message(FATAL_ERROR "The Windows SCTP check requires the UCRT64 usrsctp development package")
  endif()
  add_executable(epc_s1ap_sctp_test s1ap_sctp_test.cc)
  target_include_directories(epc_s1ap_sctp_test PRIVATE "${USRSCTP_INCLUDE_DIR}")
  target_link_libraries(epc_s1ap_sctp_test PRIVATE srsepc_s1ap_codec "${USRSCTP_LIBRARY}")
  add_test(NAME epc_s1ap_sctp_test COMMAND epc_s1ap_sctp_test)

  add_executable(windows_s1_setup_smoke windows_s1_setup_smoke.cc "${common_dir}/windows_sctp_udp.cc" ../src/mme/sms_codec.cc)
  target_include_directories(windows_s1_setup_smoke PRIVATE "${PROJECT_SOURCE_DIR}" "${USRSCTP_INCLUDE_DIR}")
  target_link_libraries(windows_s1_setup_smoke PRIVATE srsepc_s1ap_codec "${USRSCTP_LIBRARY}" ${SEC_LIBRARIES})

  add_executable(epc_s11_test s11_test.cc ../src/spgw/windows_s11.cc)
  target_include_directories(epc_s11_test PRIVATE "${PROJECT_SOURCE_DIR}")
  target_link_libraries(epc_s11_test PRIVATE ws2_32)
  add_test(NAME epc_s11_test COMMAND epc_s11_test)

  find_path(WINTUN_INCLUDE_DIR NAMES wintun.h HINTS "${PROJECT_SOURCE_DIR}/build/windows-deps/wintun/wintun/include")
  if(WINTUN_INCLUDE_DIR)
    add_executable(windows_sgi_smoke_test sgi_test.cc ../src/spgw/windows_sgi.cc)
    target_include_directories(windows_sgi_smoke_test PRIVATE "${PROJECT_SOURCE_DIR}" "${WINTUN_INCLUDE_DIR}")
    target_link_libraries(windows_sgi_smoke_test PRIVATE ws2_32 iphlpapi)
    target_link_libraries(windows_sgi_smoke_test PRIVATE -municode)

    add_subdirectory(../src/spgw spgw)
    add_executable(windows_spgw_smoke_test spgw_test.cc
      "${common_dir}/threads.c"
      "${asn1_dir}/gtpc.cc"
      "${PROJECT_SOURCE_DIR}/lib/src/gtpu/gtpu.cc")
    target_include_directories(windows_spgw_smoke_test PRIVATE "${PROJECT_SOURCE_DIR}")
    target_link_libraries(windows_spgw_smoke_test PRIVATE srsepc_sgw srsepc_components -municode)
  endif()
endif()
