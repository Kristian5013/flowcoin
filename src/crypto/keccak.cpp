// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <crypto/keccak.h>

#include <crypto/cpu_features.h>
#include <crypto/keccak_impl.h>
#include <crypto/keccak_scalar.h>

#include <array>
#include <atomic>

namespace flow::crypto {

namespace keccak_detail {

// Lane complementing (no and-not instruction assumed), four-round loop body.
void F1600Generic(uint64_t* st) noexcept
{
    KeccakF1600Scalar</*LANE_COMPLEMENTING=*/true, RoundLayout::LOOP4>(st);
}

size_t AbsorbGeneric(uint64_t* st, size_t rate_lanes, const uint8_t* data, size_t len) noexcept
{
    return KeccakAbsorb</*LANE_COMPLEMENTING=*/true, RoundLayout::LOOP4>(st, rate_lanes, data, len);
}

void PermuteInterleaved(void (*x1)(uint64_t*) noexcept, uint64_t* st, unsigned n) noexcept
{
    uint64_t lanes[KECCAK_LANES];
    for (unsigned j = 0; j < n; ++j) {
        for (size_t i = 0; i < KECCAK_LANES; ++i) lanes[i] = st[n * i + j];
        x1(lanes);
        for (size_t i = 0; i < KECCAK_LANES; ++i) st[n * i + j] = lanes[i];
    }
}

} // namespace keccak_detail

namespace {

using namespace keccak_detail;

void F1600x4Generic(uint64_t* st) noexcept { PermuteInterleaved(F1600Generic, st, 4); }
void F1600x8Generic(uint64_t* st) noexcept { PermuteInterleaved(F1600Generic, st, 8); }

#ifdef FLOWCOIN_KECCAK_HAVE_BMI2
void F1600x4Bmi2(uint64_t* st) noexcept { PermuteInterleaved(F1600Bmi2, st, 4); }
void F1600x8Bmi2(uint64_t* st) noexcept { PermuteInterleaved(F1600Bmi2, st, 8); }
#endif

struct BackendTable {
    std::array<KeccakBackend, 4> items{};
    size_t count{0};

    void Add(const KeccakBackend& backend) noexcept { items[count++] = backend; }
};

BackendTable BuildBackendTable() noexcept
{
    BackendTable table;
    table.Add({"generic", F1600Generic, F1600x4Generic, F1600x8Generic, AbsorbGeneric, 1});

    [[maybe_unused]] const CpuFeatures& cpu = GetCpuFeatures();
#ifdef FLOWCOIN_KECCAK_HAVE_BMI2
    const bool bmi = cpu.bmi1 && cpu.bmi2;
    if (bmi) table.Add({"bmi2", F1600Bmi2, F1600x4Bmi2, F1600x8Bmi2, AbsorbBmi2, 1});
#ifdef FLOWCOIN_KECCAK_HAVE_AVX2
    if (bmi && cpu.avx2) table.Add({"avx2", F1600Bmi2, F1600x4Avx2, F1600x8Avx2, AbsorbBmi2, 4});
#endif
#ifdef FLOWCOIN_KECCAK_HAVE_AVX512
    if (bmi && cpu.avx2 && cpu.avx512f && cpu.avx512vl) {
        table.Add({"avx512", F1600Avx512, F1600x4Avx512, F1600x8Avx512, AbsorbAvx512, 8});
    }
#endif
#endif
    return table;
}

const BackendTable& Backends() noexcept
{
    static const BackendTable table = BuildBackendTable();
    return table;
}

std::atomic<const KeccakBackend*> g_active_backend{nullptr};

const KeccakBackend& ActiveBackend() noexcept
{
    const KeccakBackend* backend = g_active_backend.load(std::memory_order_acquire);
    if (backend == nullptr) [[unlikely]] {
        const BackendTable& table = Backends();
        backend = &table.items[table.count - 1];
        g_active_backend.store(backend, std::memory_order_release);
    }
    return *backend;
}

} // namespace

void KeccakF1600(uint64_t state[KECCAK_LANES]) noexcept { ActiveBackend().x1(state); }
void KeccakF1600x4(uint64_t state[4 * KECCAK_LANES]) noexcept { ActiveBackend().x4(state); }
void KeccakF1600x8(uint64_t state[8 * KECCAK_LANES]) noexcept { ActiveBackend().x8(state); }

std::span<const KeccakBackend> KeccakAvailableBackends() noexcept
{
    const BackendTable& table = Backends();
    return {table.items.data(), table.count};
}

const KeccakBackend& KeccakActiveBackend() noexcept { return ActiveBackend(); }

bool KeccakSelectBackend(std::string_view name) noexcept
{
    for (const KeccakBackend& backend : KeccakAvailableBackends()) {
        if (backend.name == name) {
            g_active_backend.store(&backend, std::memory_order_release);
            return true;
        }
    }
    return false;
}

} // namespace flow::crypto
