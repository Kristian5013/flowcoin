add_executable(test_flowcoin
    test_harness.c
    test_keccak.c
    test_main.c
)
target_include_directories(test_flowcoin PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test_flowcoin PRIVATE flowcoin_core)
add_test(NAME flowcoin_tests COMMAND test_flowcoin)
