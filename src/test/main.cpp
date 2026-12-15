// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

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
    // Optional argument: run only tests whose "suite/name" contains this text.
    const std::string_view filter = argc > 1 ? std::string_view{argv[1]} : std::string_view{};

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
        if (!filter.empty() && full.find(filter) == std::string::npos) continue;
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
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        ++run;
        if (test::g_failures_in_test != 0) ++failed;
        std::printf("[%s] %s (%lld ms)\n", test::g_failures_in_test ? "FAIL" : " OK ", full.c_str(), static_cast<long long>(ms));
    }
    std::printf("\n%d test(s) run, %d failed\n", run, failed);
    return failed == 0 && run > 0 ? 0 : 1;
}
