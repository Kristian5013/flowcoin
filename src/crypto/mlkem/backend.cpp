// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/mlkem/backend.h>

#include <crypto/cpu_features.h>

#include <array>
#include <atomic>

namespace flow::crypto::mlkem::detail {
namespace {

constexpr Backend PORTABLE{
    "portable",
    portable::Ntt,
    portable::InvNttMont,
    portable::ComputeMulCache,
    portable::InnerProductNtt,
    portable::RejectionSample,
    portable::SamplePolyCbd2,
    portable::EncodePoly12,
    portable::DecodePoly12,
    portable::IsReducedPoly12,
    portable::CompressEncodeDu,
    portable::CompressEncodeDv,
    portable::DecodeDecompressDu,
    portable::DecodeDecompressDv,
    portable::MessageToPoly,
    portable::PolyToMessage,
};

#ifdef FLOWCOIN_MLKEM_HAVE_AVX2
constexpr Backend AVX2{
    "avx2",
    avx2::Ntt,
    avx2::InvNttMont,
    avx2::ComputeMulCache,
    avx2::InnerProductNtt,
    avx2::RejectionSample,
    avx2::SamplePolyCbd2,
    avx2::EncodePoly12,
    avx2::DecodePoly12,
    avx2::IsReducedPoly12,
    avx2::CompressEncodeDu,
    avx2::CompressEncodeDv,
    avx2::DecodeDecompressDu,
    avx2::DecodeDecompressDv,
    avx2::MessageToPoly,
    avx2::PolyToMessage,
};
#endif

struct BackendTable {
    std::array<Backend, 2> items{};
    size_t count{0};

    void Add(const Backend& backend) noexcept { items[count++] = backend; }
};

BackendTable BuildBackendTable() noexcept
{
    BackendTable table;
    table.Add(PORTABLE);
#ifdef FLOWCOIN_MLKEM_HAVE_AVX2
    if (GetCpuFeatures().avx2) table.Add(AVX2);
#endif
    return table;
}

const BackendTable& Backends() noexcept
{
    static const BackendTable table = BuildBackendTable();
    return table;
}

std::atomic<const Backend*> g_active_backend{nullptr};

} // namespace

std::span<const Backend> AvailableBackends() noexcept
{
    const BackendTable& table = Backends();
    return {table.items.data(), table.count};
}

const Backend& ActiveBackend() noexcept
{
    const Backend* backend = g_active_backend.load(std::memory_order_acquire);
    if (backend == nullptr) [[unlikely]] {
        const BackendTable& table = Backends();
        backend = &table.items[table.count - 1];
        g_active_backend.store(backend, std::memory_order_release);
    }
    return *backend;
}

bool SelectBackend(std::string_view name) noexcept
{
    for (const Backend& backend : AvailableBackends()) {
        if (backend.name == name) {
            g_active_backend.store(&backend, std::memory_order_release);
            return true;
        }
    }
    return false;
}

} // namespace flow::crypto::mlkem::detail
