// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Minimal self-registering unit test framework with no external dependencies.

#ifndef FLOWCOIN_TEST_UTIL_FRAMEWORK_H
#define FLOWCOIN_TEST_UTIL_FRAMEWORK_H

#include <string>
#include <vector>

namespace flow::test {

struct TestCase {
    const char* suite;
    const char* name;
    void (*fn)();
};

std::vector<TestCase>& Registry();

struct Registrar {
    Registrar(const char* suite, const char* name, void (*fn)()) { Registry().push_back({suite, name, fn}); }
};

/** Record a failed check in the currently running test. */
void ReportFailure(const char* file, int line, const std::string& message);

} // namespace flow::test

#define FLOW_TEST(suite, name)                                                                    \
    static void suite##_##name();                                                                 \
    static const ::flow::test::Registrar suite##_##name##_registrar{#suite, #name, suite##_##name}; \
    static void suite##_##name()

#define FLOW_CHECK(cond)                                                                          \
    do {                                                                                          \
        if (!(cond)) ::flow::test::ReportFailure(__FILE__, __LINE__, "check failed: " #cond);     \
    } while (0)

#define FLOW_CHECK_EQUAL(actual, expected)                                                        \
    do {                                                                                          \
        const auto& flow_actual_ = (actual);                                                      \
        const auto& flow_expected_ = (expected);                                                  \
        if (!(flow_actual_ == flow_expected_)) {                                                  \
            ::flow::test::ReportFailure(__FILE__, __LINE__,                                       \
                                        "check failed: " #actual " == " #expected);               \
        }                                                                                         \
    } while (0)

/** Check that evaluating expr throws an exception of the given type. */
#define FLOW_CHECK_THROWS(expr, exception)                                                       \
    do {                                                                                          \
        bool flow_threw_ = false;                                                                 \
        try {                                                                                     \
            (void)(expr);                                                                         \
        } catch (const exception&) {                                                              \
            flow_threw_ = true;                                                                   \
        }                                                                                         \
        if (!flow_threw_) {                                                                       \
            ::flow::test::ReportFailure(__FILE__, __LINE__, "no " #exception " from: " #expr);    \
        }                                                                                         \
    } while (0)

#endif // FLOWCOIN_TEST_UTIL_FRAMEWORK_H
