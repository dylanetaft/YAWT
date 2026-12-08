cmake_minimum_required(VERSION 3.14)

find_package(unity REQUIRED)

add_executable(yawt_tests
    test_main.c
    test_qpack_prefix_int.c
    test_qpack_literal_literal.c
    test_huffman.c
    test_h3.c
    test_pn_window.c
    test_ack_range.c
    test_frame_parse.c
    test_cid.c
    test_spin.c
    test_retry.c
    test_crypto_hp.c
    test_transport_params.c
)

target_link_libraries(yawt_tests PRIVATE unity::framework yawt)

# yawt target already propagates public headers and dependency includes transitively.
# Only add paths not covered by the yawt target.
target_include_directories(yawt_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
)

if(YAWT_ENABLE_LOGGING)
  target_compile_definitions(yawt_tests PRIVATE
    YAWT_ENABLE_LOGGING
    YAWT_LOG_LEVEL=${YAWT_LOG_LEVEL}
  )
endif()

add_dependencies(yawt_tests yawt)
add_test(NAME yawt_tests COMMAND yawt_tests)

# Flow-control enforcement: forks a second process and speaks real QUIC over UDP
# loopback, so it is its own test rather than a yawt_tests case. Needs openssl to
# mint a short-lived self-signed cert, the same way the python integration tests do.
find_program(OPENSSL_EXECUTABLE openssl REQUIRED)
add_executable(fc_limits test_fc_limits.c)
target_link_libraries(fc_limits PRIVATE yawt)
target_include_directories(fc_limits PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
)
add_dependencies(fc_limits yawt)
add_test(NAME fc_flow_control_integration COMMAND fc_limits)
set_tests_properties(fc_flow_control_integration PROPERTIES SKIP_RETURN_CODE 77)

# Stream lifecycle: peer auto-creation, close-time MAX_STREAMS, final-size
# credit, and reaping, over a real handshake. Same socket + openssl needs as
# fc_limits, so it is its own ctest too.
add_executable(stream_lifecycle test_stream_lifecycle.c)
target_link_libraries(stream_lifecycle PRIVATE yawt)
target_include_directories(stream_lifecycle PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../src
)
add_dependencies(stream_lifecycle yawt)
add_test(NAME stream_lifecycle_integration COMMAND stream_lifecycle)
set_tests_properties(stream_lifecycle_integration PROPERTIES SKIP_RETURN_CODE 77)

if(BUILD_EXAMPLES)
  find_program(PYTHON3 python3 REQUIRED)
  # Integration tests default YAWT_BUILD_DIR to ../../build relative to the
  # test scripts (which resolves to the superbuild binary dir).
  # Scripts look for: ${YAWT_BUILD_DIR}/yawt-prefix/src/yawt-build/examples/<binary>
  # (the ExternalProject build tree — no `make install` needed).
  # Override with YAWT_EXAMPLES_DIR to test installed binaries instead.
  add_test(NAME h3_server_integration
    COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_h3_server.py
  )
  add_test(NAME h3_client_integration
    COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_h3_client.py
  )
  add_test(NAME wt_integration
    COMMAND ${PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/integration/test_wt.py
  )
endif()
