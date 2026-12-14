# SPDX-License-Identifier: LicenseRef-CSSL-1.0
#
# upf_app unit tests. Enabled with -DUPF_UNIT_TESTS=ON.
# Uses the system GoogleTest when present, otherwise downloads its sources.

find_package(GTest QUIET)
if(NOT GTest_FOUND)
  # Download only and build gtest here: googletest's own project() would
  # inherit upf_app's BPF toolchain settings (cmake/toolchain.cmake).
  include(FetchContent)
  FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
  )
  FetchContent_GetProperties(googletest)
  if(NOT googletest_POPULATED)
    FetchContent_Populate(googletest)
  endif()
  set(GTEST_DIR ${googletest_SOURCE_DIR}/googletest)
  add_library(upf_gtest_main STATIC
    ${GTEST_DIR}/src/gtest-all.cc
    ${GTEST_DIR}/src/gtest_main.cc
  )
  target_include_directories(upf_gtest_main SYSTEM PUBLIC ${GTEST_DIR}/include)
  target_include_directories(upf_gtest_main PRIVATE ${GTEST_DIR})
  target_link_libraries(upf_gtest_main PUBLIC pthread)
  add_library(GTest::gtest_main ALIAS upf_gtest_main)
endif()

include(GoogleTest)

# Tests compile the flavour-neutral sources directly: they need neither a
# datapath nor the N4 stack.
add_executable(upf_app_unit_tests
  usage/UsageReportingServiceTest.cpp
  usage/UsageReportEncoderTest.cpp
  usage/UrrConversionTest.cpp
  usage/UsageReportResponsesTest.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../control/usage/UsageReportingService.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../control/usage/UrrConversion.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/../control/usage/UsageReportResponses.cpp
)
target_include_directories(upf_app_unit_tests PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../control/usage
)
target_link_libraries(upf_app_unit_tests PRIVATE
  upf_datapath_api upf_model GTest::gtest_main
  fmt  # pfcp exceptions (msg_pfcp.hpp)
)
gtest_discover_tests(upf_app_unit_tests DISCOVERY_MODE PRE_TEST)
