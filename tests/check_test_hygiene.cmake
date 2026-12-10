# Test-suite hygiene: only tests/support may touch implementation headers or
# own UDP sockets. Keeping this a CTest means it runs with the normal test
# target and fails CI.

file(GLOB_RECURSE test_files
    RELATIVE "${CMAKE_CURRENT_LIST_DIR}"
    "${CMAKE_CURRENT_LIST_DIR}/*.c"
    "${CMAKE_CURRENT_LIST_DIR}/*.h")

set(impl_violations "")
set(socket_violations "")
foreach(file IN LISTS test_files)
  if(file MATCHES "^support/")
    continue()
  endif()

  file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/${file}" impl_includes
      REGEX "^[ \t]*#[ \t]*include[ \t]*[\"<]impl/")
  if(impl_includes)
    string(APPEND impl_violations "  ${file}\n")
  endif()

  file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/${file}" socket_includes
      REGEX "^[ \t]*#[ \t]*include[ \t]*[<\"](poll|sys/socket)\\.h[>\"]")
  if(socket_includes)
    string(APPEND socket_violations "  ${file}\n")
  endif()
endforeach()

if(impl_violations)
  message(FATAL_ERROR
      "Test files must not include impl/ headers directly. "
      "Use tests/support/ instead:\n${impl_violations}")
endif()

if(socket_violations)
  message(FATAL_ERROR
      "Test files must not own sockets directly. "
      "Use tests/support/udp_harness.h instead:\n${socket_violations}")
endif()
