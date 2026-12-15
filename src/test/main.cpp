// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// test_flowcoin: the unit tests.
//
// Usage: test_flowcoin [--run_test=SUITE[/NAME]] [--list] [TEXT]
//   --run_test=SUITE       run the tests of one suite (ctest runs one suite per test)
//   --run_test=SUITE/NAME  run one test
//   --list                 print the names of the selected tests instead of running them
//   TEXT                   run the tests whose SUITE/NAME contains TEXT

#include <test/util/framework.h>

#include <crypto/chacha20.h>
#include <crypto/cpu_features.h>
#include <crypto/keccak.h>
#include <crypto/mlkem/backend.h>
#include <crypto/poly1305.h>
#include <random.h>

#include <chrono>
#include <cstdio>
#include <exception>
#include <string>
#include <string_view>

namespace flow::test {
namespace {
int g_failures_in_test{0};
} // namespace

std::vector<TestCase>& Registry()
{
    static std::vector<TestCase> registry;
    return registry;
}

void ReportFailure(const char* file, int line, const std::string& message)
{
    ++g_failures_in_test;
    std::fprintf(stderr, "    %s:%d: %s\n", file, line, message.c_str());
}

} // namespace flow::test

int main(int argc, char** argv)
{
    using namespace flow;
    std::string_view run_test; // a suite, or one test as suite/name
    std::string_view filter;   // text that suite/name must contain
    bool list = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};
        if (arg.starts_with("--run_test=")) {
            run_test = arg.substr(std::string_view{"--run_test="}.size());
        } else if (arg == "--list") {
            list = true;
        } else if (!arg.starts_with("-") && filter.empty()) {
            filter = arg;
        } else {
            std::fprintf(stderr, "usage: %s [--run_test=SUITE[/NAME]] [--list] [TEXT]\n", argv[0]);
            return arg == "-h" || arg == "--help" ? 0 : 1;
        }
    }
    auto selected = [&](const test::TestCase& tc, const std::string& full) {
        if (!run_test.empty() && run_test != tc.suite && run_test != full) return false;
        return filter.empty() || full.find(filter) != std::string::npos;
    };
    if (list) {
        for (const test::TestCase& tc : test::Registry()) {
            const std::string full = std::string{tc.suite} + "/" + tc.name;
            if (selected(tc, full)) std::printf("%s\n", full.c_str());
        }
        return 0;
    }

    std::printf("CPU features: %s\n", crypto::CpuFeaturesToString(crypto::GetCpuFeatures()).c_str());
    std::printf("Keccak back ends:");
    for (const auto& backend : crypto::KeccakAvailableBackends()) {
        std::printf(" %.*s", static_cast<int>(backend.name.size()), backend.name.data());
    }
    std::printf(" (default: %.*s)\n", static_cast<int>(crypto::KeccakActiveBackend().name.size()),
                crypto::KeccakActiveBackend().name.data());
    std::printf("ML-KEM kernel back ends:");
    for (const auto& backend : crypto::mlkem::detail::AvailableBackends()) {
        std::printf(" %.*s", static_cast<int>(backend.name.size()), backend.name.data());
    }
    std::printf(" (default: %.*s)\n", static_cast<int>(crypto::mlkem::detail::ActiveBackend().name.size()),
                crypto::mlkem::detail::ActiveBackend().name.data());
    std::printf("ChaCha20 back ends:");
    for (const auto& backend : crypto::ChaCha20AvailableBackends()) {
        std::printf(" %.*s", static_cast<int>(backend.name.size()), backend.name.data());
    }
    std::printf(" (default: %.*s)\n", static_cast<int>(crypto::ChaCha20ActiveBackend().name.size()),
                crypto::ChaCha20ActiveBackend().name.data());
    std::printf("Poly1305 back ends:");
    for (const auto& backend : crypto::Poly1305AvailableBackends()) {
        std::printf(" %.*s", static_cast<int>(backend.name.size()), backend.name.data());
    }
    std::printf(" (default: %.*s)\n", static_cast<int>(crypto::Poly1305ActiveBackend().name.size()),
                crypto::Poly1305ActiveBackend().name.data());
    std::printf("RNG sources: %s\n\n", RandomSourcesToString().c_str());

    int run = 0, failed = 0;
    for (const test::TestCase& tc : test::Registry()) {
        const std::string full = std::string{tc.suite} + "/" + tc.name;
        if (!selected(tc, full)) continue;
        test::g_failures_in_test = 0;
        const auto start = std::chrono::steady_clock::now();
        // An exception that escapes a test fails it, not the whole run.
        try {
            tc.fn();
        } catch (const std::exception& e) {
            test::ReportFailure(__FILE__, __LINE__, std::string{"uncaught exception: "} + e.what());
        } catch (...) {
            test::ReportFailure(__FILE__, __LINE__, "uncaught exception");
        }
        const auto elapsed = std::chrono::steady_clock::now() - start;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
        ++run;
        if (test::g_failures_in_test != 0) ++failed;
        std::printf("[%s] %s (%lld ms)\n", test::g_failures_in_test ? "FAIL" : " OK ", full.c_str(),
                    static_cast<long long>(ms));
    }
    std::printf("\n%d test(s) run, %d failed\n", run, failed);
    return failed == 0 && run > 0 ? 0 : 1;
}
