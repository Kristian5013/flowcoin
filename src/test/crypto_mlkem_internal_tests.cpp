// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of the ML-KEM building blocks in src/crypto/mlkem/: arithmetic mod
// q, the NTT, compression and encoding, sampling, K-PKE and the KEM. Each
// block is checked against reference code that follows the FIPS 203
// pseudocode literally, with canonical values in [0, q) and one SHA-3 call
// per hash; the reductions and the compression also exhaustively. The
// NIST and OpenSSL vectors are in crypto_mlkem_tests.cpp.

#include <test/util/framework.h>
#include <test/util/keccak_backends.h>
#include <test/util/mlkem_backends.h>

#include <crypto/cpu_features.h>
#include <crypto/keccak.h>
#include <crypto/mlkem/backend.h>
#include <crypto/mlkem/encoding.h>
#include <crypto/mlkem/field.h>
#include <crypto/mlkem/kpke.h>
#include <crypto/mlkem/mlkem.h>
#include <crypto/mlkem/ntt.h>
#include <crypto/mlkem/params.h>
#include <crypto/mlkem/poly.h>
#include <crypto/mlkem/sampling.h>
#include <crypto/sha3.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::crypto;
using namespace flow::crypto::mlkem;
using namespace flow::crypto::mlkem::detail;

namespace {

using Bytes = std::vector<uint8_t>;

/** A deterministic stream of test bytes: SHAKE128(label). */
class TestRng
{
public:
    explicit TestRng(std::string_view label) { m_xof.Write(StringBytes(label)); }

    Bytes Next(size_t len)
    {
        Bytes out(len);
        m_xof.Squeeze(out);
        return out;
    }
    /** A value in [low, high]; the bias of the reduction does not matter here. */
    int32_t Between(int32_t low, int32_t high)
    {
        uint8_t b[4];
        m_xof.Squeeze(b);
        const uint32_t span = static_cast<uint32_t>(high - low) + 1;
        return low + static_cast<int32_t>((uint32_t{b[0]} | b[1] << 8 | b[2] << 16 | uint32_t{b[3]} << 24) % span);
    }

private:
    SHAKE128 m_xof;
};

Bytes Concat(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
    Bytes out(a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// ---------------------------------------------------------------------------
// Reference code: FIPS 203 pseudocode, values in [0, q)
// ---------------------------------------------------------------------------

using RefPoly = std::array<int32_t, DEGREE>;

int32_t RefMod(int64_t x)
{
    x %= Q;
    return static_cast<int32_t>(x < 0 ? x + Q : x);
}

int32_t RefPow(int32_t base, unsigned exponent)
{
    int64_t r = 1;
    for (unsigned i = 0; i < exponent; ++i) r = RefMod(r * base);
    return static_cast<int32_t>(r);
}

unsigned RefBitRev7(unsigned i)
{
    unsigned r = 0;
    for (unsigned b = 0; b < 7; ++b) r = 2 * r + ((i >> b) & 1);
    return r;
}

RefPoly ToRef(const Poly& p)
{
    RefPoly r;
    for (size_t i = 0; i < DEGREE; ++i) r[i] = RefMod(p.coeffs[i]);
    return r;
}

Poly FromRef(const RefPoly& r)
{
    Poly p;
    for (size_t i = 0; i < DEGREE; ++i) p.coeffs[i] = static_cast<int16_t>(r[i]);
    return p;
}

/** NTT (algorithm 9). */
RefPoly RefNtt(RefPoly f)
{
    unsigned i = 1;
    for (unsigned len = 128; len >= 2; len /= 2) {
        for (unsigned start = 0; start < 256; start += 2 * len) {
            const int64_t zeta = RefPow(17, RefBitRev7(i));
            ++i;
            for (unsigned j = start; j < start + len; ++j) {
                const int32_t t = RefMod(zeta * f[j + len]);
                f[j + len] = RefMod(f[j] - t);
                f[j] = RefMod(f[j] + t);
            }
        }
    }
    return f;
}

/** NTT^-1 (algorithm 10). */
RefPoly RefInvNtt(RefPoly f)
{
    unsigned i = 127;
    for (unsigned len = 2; len <= 128; len *= 2) {
        for (unsigned start = 0; start < 256; start += 2 * len) {
            const int64_t zeta = RefPow(17, RefBitRev7(i));
            --i;
            for (unsigned j = start; j < start + len; ++j) {
                const int32_t t = f[j];
                f[j] = RefMod(t + f[j + len]);
                f[j + len] = RefMod(zeta * (f[j + len] - t));
            }
        }
    }
    for (int32_t& c : f) c = RefMod(int64_t{c} * 3303);
    return f;
}

/** MultiplyNTTs (algorithm 11) with BaseCaseMultiply (algorithm 12). */
RefPoly RefMultiplyNtts(const RefPoly& f, const RefPoly& g)
{
    RefPoly h;
    for (unsigned i = 0; i < 128; ++i) {
        const int64_t gamma = RefPow(17, 2 * RefBitRev7(i) + 1);
        const int64_t a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1];
        h[2 * i] = RefMod(a0 * b0 + RefMod(a1 * b1) * gamma);
        h[2 * i + 1] = RefMod(a0 * b1 + a1 * b0);
    }
    return h;
}

RefPoly RefAdd(const RefPoly& a, const RefPoly& b)
{
    RefPoly r;
    for (size_t i = 0; i < DEGREE; ++i) r[i] = RefMod(a[i] + b[i]);
    return r;
}

/** The product in Z_q[X] / (X^256 + 1), schoolbook. */
RefPoly RefRingMul(const RefPoly& a, const RefPoly& b)
{
    std::array<int64_t, DEGREE> acc{};
    for (size_t i = 0; i < DEGREE; ++i) {
        for (size_t j = 0; j < DEGREE; ++j) {
            if (i + j < DEGREE) {
                acc[i + j] += int64_t{a[i]} * b[j];
            } else {
                acc[i + j - DEGREE] -= int64_t{a[i]} * b[j]; // X^256 = -1
            }
        }
    }
    RefPoly r;
    for (size_t i = 0; i < DEGREE; ++i) r[i] = RefMod(acc[i]);
    return r;
}

/** BytesToBits (algorithm 4). */
std::vector<uint8_t> RefBytesToBits(std::span<const uint8_t> bytes)
{
    std::vector<uint8_t> bits(8 * bytes.size());
    for (size_t i = 0; i < bytes.size(); ++i) {
        uint8_t c = bytes[i];
        for (size_t j = 0; j < 8; ++j) {
            bits[8 * i + j] = c % 2;
            c /= 2;
        }
    }
    return bits;
}

/** BitsToBytes (algorithm 3). */
Bytes RefBitsToBytes(const std::vector<uint8_t>& bits)
{
    Bytes bytes(bits.size() / 8);
    for (size_t i = 0; i < bits.size(); ++i) bytes[i / 8] = static_cast<uint8_t>(bytes[i / 8] + (bits[i] << (i % 8)));
    return bytes;
}

/** ByteEncode_d (algorithm 5) of values in [0, 2^d), or [0, q) for d = 12. */
Bytes RefByteEncode(unsigned d, const RefPoly& f)
{
    std::vector<uint8_t> bits(256 * d);
    for (size_t i = 0; i < 256; ++i) {
        int32_t a = f[i];
        for (size_t j = 0; j < d; ++j) {
            bits[i * d + j] = static_cast<uint8_t>(a % 2);
            a = (a - bits[i * d + j]) / 2;
        }
    }
    return RefBitsToBytes(bits);
}

/** ByteDecode_d (algorithm 6): values mod 2^d, or mod q for d = 12. */
RefPoly RefByteDecode(unsigned d, std::span<const uint8_t> in)
{
    const std::vector<uint8_t> bits = RefBytesToBits(in);
    const int64_t m = d < 12 ? int64_t{1} << d : Q;
    RefPoly f;
    for (size_t i = 0; i < 256; ++i) {
        int64_t value = 0;
        for (size_t j = 0; j < d; ++j) value += int64_t{bits[i * d + j]} << j;
        f[i] = static_cast<int32_t>(value % m);
    }
    return f;
}

/** Compress_d (equation 4.7): round(2^d x / q) mod 2^d, rounding as floor((2^(d+1) x + q) / 2q). */
int32_t RefCompress(unsigned d, int32_t x)
{
    return static_cast<int32_t>((((int64_t{x} << (d + 1)) + Q) / (2 * Q)) % (int64_t{1} << d));
}

/** Decompress_d (equation 4.8): round(q y / 2^d) = floor((2 q y + 2^d) / 2^(d+1)). */
int32_t RefDecompress(unsigned d, int32_t y)
{
    return static_cast<int32_t>((2 * int64_t{Q} * y + (int64_t{1} << d)) >> (d + 1));
}

RefPoly RefCompressPoly(unsigned d, const RefPoly& f)
{
    RefPoly r;
    for (size_t i = 0; i < DEGREE; ++i) r[i] = RefCompress(d, f[i]);
    return r;
}

RefPoly RefDecompressPoly(unsigned d, const RefPoly& f)
{
    RefPoly r;
    for (size_t i = 0; i < DEGREE; ++i) r[i] = RefDecompress(d, f[i]);
    return r;
}

/** SampleNTT (algorithm 7), squeezing 3 bytes at a time. Sets *xof_bytes to the number of bytes it used. */
RefPoly RefSampleNtt(std::span<const uint8_t> b, size_t* xof_bytes = nullptr)
{
    SHAKE128 xof;
    xof.Write(b);
    RefPoly a{};
    size_t j = 0, used = 0;
    while (j < 256) {
        uint8_t c[3];
        xof.Squeeze(c);
        used += 3;
        const int32_t d1 = c[0] + 256 * (c[1] % 16);
        const int32_t d2 = c[1] / 16 + 16 * c[2];
        if (d1 < Q) a[j++] = d1;
        if (d2 < Q && j < 256) a[j++] = d2;
    }
    if (xof_bytes != nullptr) *xof_bytes = used;
    return a;
}

/** SamplePolyCBD_eta (algorithm 8). */
RefPoly RefSamplePolyCbd(unsigned eta, std::span<const uint8_t> in)
{
    const std::vector<uint8_t> bits = RefBytesToBits(in);
    RefPoly f;
    for (size_t i = 0; i < 256; ++i) {
        int32_t x = 0, y = 0;
        for (size_t j = 0; j < eta; ++j) {
            x += bits[2 * i * eta + j];
            y += bits[2 * i * eta + eta + j];
        }
        f[i] = RefMod(x - y);
    }
    return f;
}

/** PRF_eta(s, b) = SHAKE256(s || b) to 64 eta bytes (section 4.1). */
Bytes RefPrf(unsigned eta, std::span<const uint8_t> s, uint8_t b)
{
    Bytes out(64 * eta);
    SHAKE256 shake;
    shake.Write(s).Write({&b, 1});
    shake.Squeeze(out);
    return out;
}

Bytes RefH(std::span<const uint8_t> s)
{
    const auto h = Sha3_256(s);
    return {h.begin(), h.end()};
}

Bytes RefJ(std::span<const uint8_t> s)
{
    Bytes out(32);
    Shake256(out, s);
    return out;
}

std::pair<Bytes, Bytes> RefG(std::span<const uint8_t> c)
{
    const auto g = Sha3_512(c);
    return {Bytes(g.begin(), g.begin() + 32), Bytes(g.begin() + 32, g.end())};
}

Bytes Seed34(std::span<const uint8_t> rho, size_t j, size_t i)
{
    Bytes b(rho.begin(), rho.end());
    b.push_back(static_cast<uint8_t>(j));
    b.push_back(static_cast<uint8_t>(i));
    return b;
}

/** K-PKE.KeyGen (algorithm 13): (ek_PKE, dk_PKE). */
std::pair<Bytes, Bytes> RefPkeKeyGen(std::span<const uint8_t> d)
{
    Bytes g_input(d.begin(), d.end());
    g_input.push_back(static_cast<uint8_t>(K));
    const auto [rho, sigma] = RefG(g_input);
    uint8_t n = 0;
    RefPoly a[K][K], s[K], e[K], s_hat[K], e_hat[K];
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) a[i][j] = RefSampleNtt(Seed34(rho, j, i));
    }
    for (size_t i = 0; i < K; ++i) s[i] = RefSamplePolyCbd(ETA1, RefPrf(ETA1, sigma, n++));
    for (size_t i = 0; i < K; ++i) e[i] = RefSamplePolyCbd(ETA1, RefPrf(ETA1, sigma, n++));
    for (size_t i = 0; i < K; ++i) s_hat[i] = RefNtt(s[i]);
    for (size_t i = 0; i < K; ++i) e_hat[i] = RefNtt(e[i]);
    Bytes ek, dk;
    for (size_t i = 0; i < K; ++i) {
        RefPoly t_hat = e_hat[i];
        for (size_t j = 0; j < K; ++j) t_hat = RefAdd(t_hat, RefMultiplyNtts(a[i][j], s_hat[j]));
        const Bytes t_bytes = RefByteEncode(12, t_hat);
        const Bytes s_bytes = RefByteEncode(12, s_hat[i]);
        ek.insert(ek.end(), t_bytes.begin(), t_bytes.end());
        dk.insert(dk.end(), s_bytes.begin(), s_bytes.end());
    }
    ek.insert(ek.end(), rho.begin(), rho.end());
    return {ek, dk};
}

/** K-PKE.Encrypt (algorithm 14). */
Bytes RefPkeEncrypt(std::span<const uint8_t> ek, std::span<const uint8_t> m, std::span<const uint8_t> r)
{
    uint8_t n = 0;
    RefPoly t_hat[K], a[K][K], y[K], e1[K], y_hat[K];
    for (size_t i = 0; i < K; ++i) t_hat[i] = RefByteDecode(12, ek.subspan(384 * i, 384));
    const auto rho = ek.subspan(384 * K, 32);
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) a[i][j] = RefSampleNtt(Seed34(rho, j, i));
    }
    for (size_t i = 0; i < K; ++i) y[i] = RefSamplePolyCbd(ETA1, RefPrf(ETA1, r, n++));
    for (size_t i = 0; i < K; ++i) e1[i] = RefSamplePolyCbd(ETA2, RefPrf(ETA2, r, n++));
    const RefPoly e2 = RefSamplePolyCbd(ETA2, RefPrf(ETA2, r, n++));
    for (size_t i = 0; i < K; ++i) y_hat[i] = RefNtt(y[i]);
    Bytes c;
    for (size_t i = 0; i < K; ++i) {
        RefPoly acc{}; // (A^T o y)[i] = sum_j A[j][i] o y[j]
        for (size_t j = 0; j < K; ++j) acc = RefAdd(acc, RefMultiplyNtts(a[j][i], y_hat[j]));
        const RefPoly u = RefAdd(RefInvNtt(acc), e1[i]);
        const Bytes c1 = RefByteEncode(DU, RefCompressPoly(DU, u));
        c.insert(c.end(), c1.begin(), c1.end());
    }
    const RefPoly mu = RefDecompressPoly(1, RefByteDecode(1, m));
    RefPoly acc{};
    for (size_t j = 0; j < K; ++j) acc = RefAdd(acc, RefMultiplyNtts(t_hat[j], y_hat[j]));
    const RefPoly v = RefAdd(RefAdd(RefInvNtt(acc), e2), mu);
    const Bytes c2 = RefByteEncode(DV, RefCompressPoly(DV, v));
    c.insert(c.end(), c2.begin(), c2.end());
    return c;
}

/** K-PKE.Decrypt (algorithm 15). */
Bytes RefPkeDecrypt(std::span<const uint8_t> dk, std::span<const uint8_t> c)
{
    RefPoly acc{};
    for (size_t i = 0; i < K; ++i) {
        const RefPoly u = RefDecompressPoly(DU, RefByteDecode(DU, c.subspan(32 * DU * i, 32 * DU)));
        const RefPoly s_hat = RefByteDecode(12, dk.subspan(384 * i, 384));
        acc = RefAdd(acc, RefMultiplyNtts(s_hat, RefNtt(u)));
    }
    const RefPoly v = RefDecompressPoly(DV, RefByteDecode(DV, c.subspan(32 * DU * K, 32 * DV)));
    const RefPoly product = RefInvNtt(acc);
    RefPoly w;
    for (size_t i = 0; i < DEGREE; ++i) w[i] = RefMod(v[i] - product[i]);
    return RefByteEncode(1, RefCompressPoly(1, w));
}

/** ML-KEM.KeyGen_internal (algorithm 16): (ek, dk). */
std::pair<Bytes, Bytes> RefKeyGen(std::span<const uint8_t> d, std::span<const uint8_t> z)
{
    auto [ek, dk] = RefPkeKeyGen(d);
    const Bytes h = RefH(ek);
    dk.insert(dk.end(), ek.begin(), ek.end());
    dk.insert(dk.end(), h.begin(), h.end());
    dk.insert(dk.end(), z.begin(), z.end());
    return {ek, dk};
}

/** ML-KEM.Encaps_internal (algorithm 17): (K, c). */
std::pair<Bytes, Bytes> RefEncaps(std::span<const uint8_t> ek, std::span<const uint8_t> m)
{
    const auto [key, r] = RefG(Concat(m, RefH(ek)));
    return {key, RefPkeEncrypt(ek, m, r)};
}

/** ML-KEM.Decaps_internal (algorithm 18). */
Bytes RefDecaps(std::span<const uint8_t> dk, std::span<const uint8_t> c)
{
    const auto dk_pke = dk.subspan(0, 384 * K);
    const auto ek = dk.subspan(384 * K, 384 * K + 32);
    const auto h = dk.subspan(768 * K + 32, 32);
    const auto z = dk.subspan(768 * K + 64, 32);
    const Bytes m = RefPkeDecrypt(dk_pke, c);
    const auto [key, r] = RefG(Concat(m, h));
    const Bytes rejection_key = RefJ(Concat(z, c));
    const Bytes c2 = RefPkeEncrypt(ek, m, r);
    return std::equal(c.begin(), c.end(), c2.begin(), c2.end()) ? key : rejection_key;
}

// ---------------------------------------------------------------------------
// Test inputs
// ---------------------------------------------------------------------------

/** Coefficients drawn from [low, high], or all equal to an end of it in the first two rounds. */
Poly TestPoly(TestRng& rng, int round, int32_t low, int32_t high)
{
    Poly p;
    for (int16_t& c : p.coeffs) {
        c = static_cast<int16_t>(round == 0 ? low : round == 1 ? high : rng.Between(low, high));
    }
    return p;
}

bool InRange(const Poly& p, int32_t low, int32_t high)
{
    for (const int16_t c : p.coeffs) {
        if (c < low || c > high) return false;
    }
    return true;
}

/** p * 2^shift mod q, coefficient-wise, to compare Montgomery-scaled results. */
RefPoly Scaled(const Poly& p, int shift)
{
    RefPoly r = ToRef(p);
    for (int32_t& c : r) c = RefMod(int64_t{c} << shift);
    return r;
}

template <unsigned D>
bool CompressMatchesReference()
{
    for (int32_t x = 0; x < Q; ++x) {
        if (Compress<D>(static_cast<uint16_t>(x)) != RefCompress(D, x)) return false;
    }
    for (int32_t y = 0; y < (1 << D); ++y) {
        if (Decompress<D>(static_cast<uint16_t>(y)) != RefDecompress(D, y)) return false;
    }
    return true;
}

/** Undo a forced batch width when a test ends. */
struct RestoreWidth {
    ~RestoreWidth() { SetBatchWidthForTesting(0); }
};

constexpr unsigned BATCH_WIDTHS[]{1, 4, 8};

} // namespace

// ---------------------------------------------------------------------------
// Arithmetic
// ---------------------------------------------------------------------------

FLOW_TEST(mlkem_internal, barrett_reduction_exhaustive)
{
    bool ok = true;
    for (int32_t a = std::numeric_limits<int16_t>::min(); a <= std::numeric_limits<int16_t>::max(); ++a) {
        const int16_t r = BarrettReduce(static_cast<int16_t>(a));
        const int16_t c = Canonical(static_cast<int16_t>(a));
        ok &= RefMod(r) == RefMod(a) && r >= -(Q - 1) / 2 && r <= (Q - 1) / 2;
        ok &= c == RefMod(a);
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(mlkem_internal, montgomery_reduction)
{
    // Every 7th input of the documented domain |a| < q * 2^15, and every
    // input near its ends.
    constexpr int32_t LIMIT{Q * (1 << 15) - 1};
    bool ok = true;
    const auto check = [&](int32_t a) {
        const int16_t r = MontgomeryReduce(a);
        ok &= RefMod(int64_t{r} << 16) == RefMod(a) && r > -Q && r < Q;
    };
    for (int32_t a = -LIMIT; a <= LIMIT; a += 7) check(a);
    for (int32_t d = 0; d < (1 << 17); ++d) {
        check(LIMIT - d);
        check(-LIMIT + d);
        check(d);
        check(-d);
    }
    FLOW_CHECK(ok);
}

FLOW_TEST(mlkem_internal, ntt_constants)
{
    for (unsigned i = 0; i < 128; ++i) {
        FLOW_CHECK_EQUAL(RefMod(NTT_ZETAS[i]), RefMod(int64_t{RefPow(17, RefBitRev7(i))} << 16));
        FLOW_CHECK_EQUAL(RefMod(BASEMUL_GAMMAS[i]), RefMod(int64_t{RefPow(17, 2 * RefBitRev7(i) + 1)} << 16));
        FLOW_CHECK(std::abs(NTT_ZETAS[i]) <= (Q - 1) / 2 && std::abs(BASEMUL_GAMMAS[i]) <= (Q - 1) / 2);
    }
    FLOW_CHECK_EQUAL(RefMod(MONT_R), RefMod(int64_t{1} << 32));
    FLOW_CHECK_EQUAL(RefMod(int64_t{INVNTT_SCALE} * 128), RefMod(int64_t{1} << 32));
}

// ---------------------------------------------------------------------------
// NTT
// ---------------------------------------------------------------------------

FLOW_TEST(mlkem_internal, ntt_matches_fips_pseudocode)
{
    TestRng rng("FlowCoin ML-KEM test: NTT");
    for (int round = 0; round < 200; ++round) {
        Poly p = TestPoly(rng, round, -(Q - 1), Q - 1);
        const RefPoly expected = RefNtt(ToRef(p));
        Ntt(p);
        FLOW_CHECK(ToRef(p) == expected);
        FLOW_CHECK(InRange(p, -(Q - 1) / 2, (Q - 1) / 2));
    }
}

FLOW_TEST(mlkem_internal, inverse_ntt_matches_fips_pseudocode)
{
    TestRng rng("FlowCoin ML-KEM test: inverse NTT");
    for (int round = 0; round < 200; ++round) {
        Poly p = TestPoly(rng, round, -(Q - 1), Q - 1);
        const RefPoly expected = RefInvNtt(ToRef(p));
        InvNttMont(p);
        FLOW_CHECK(ToRef(p) == Scaled(FromRef(expected), 16)); // times R
        FLOW_CHECK(InRange(p, -(Q - 1), Q - 1));
    }
}

FLOW_TEST(mlkem_internal, ntt_products_are_ring_products)
{
    // Checks the reference itself: NTT^-1(NTT(a) o NTT(b)) is the product in
    // Z_q[X] / (X^256 + 1).
    TestRng rng("FlowCoin ML-KEM test: ring products");
    for (int round = 0; round < 20; ++round) {
        const RefPoly a = ToRef(TestPoly(rng, round, 0, Q - 1));
        const RefPoly b = ToRef(TestPoly(rng, round + 1, 0, Q - 1));
        FLOW_CHECK(RefInvNtt(RefMultiplyNtts(RefNtt(a), RefNtt(b))) == RefRingMul(a, b));
        FLOW_CHECK(RefInvNtt(RefNtt(a)) == a);
    }
}

FLOW_TEST(mlkem_internal, inner_product_matches_fips_pseudocode)
{
    // The extremes of the documented input bounds come first: they push the
    // 32-bit accumulation to its limit.
    TestRng rng("FlowCoin ML-KEM test: inner products");
    for (int round = 0; round < 100; ++round) {
        PolyVec a, b;
        for (size_t j = 0; j < K; ++j) {
            a[j] = TestPoly(rng, round, -(Q - 1), Q - 1);
            b[j] = TestPoly(rng, round, -(Q - 1) / 2, (Q - 1) / 2);
        }
        PolyVecMulCache cache;
        ComputeMulCache(b, cache);
        Poly r;
        InnerProductNtt(a, b, cache, r);
        RefPoly expected{};
        for (size_t j = 0; j < K; ++j) expected = RefAdd(expected, RefMultiplyNtts(ToRef(a[j]), ToRef(b[j])));
        FLOW_CHECK(Scaled(r, 16) == expected); // r carries a factor 2^-16
        FLOW_CHECK(InRange(r, -(Q - 1), Q - 1));
    }
}

// ---------------------------------------------------------------------------
// Compression and encoding
// ---------------------------------------------------------------------------

FLOW_TEST(mlkem_internal, compress_and_decompress_exhaustive)
{
    // Every d the multiply-and-shift division is claimed for, not only the
    // d_u = 10, d_v = 4 and 1 that ML-KEM-768 uses.
    FLOW_CHECK(CompressMatchesReference<1>());
    FLOW_CHECK(CompressMatchesReference<2>());
    FLOW_CHECK(CompressMatchesReference<3>());
    FLOW_CHECK(CompressMatchesReference<4>());
    FLOW_CHECK(CompressMatchesReference<5>());
    FLOW_CHECK(CompressMatchesReference<6>());
    FLOW_CHECK(CompressMatchesReference<7>());
    FLOW_CHECK(CompressMatchesReference<8>());
    FLOW_CHECK(CompressMatchesReference<9>());
    FLOW_CHECK(CompressMatchesReference<10>());
    FLOW_CHECK(CompressMatchesReference<11>());
}

FLOW_TEST(mlkem_internal, byte_encode_and_decode_match_fips_pseudocode)
{
    TestRng rng("FlowCoin ML-KEM test: encoding");
    for (int round = 0; round < 100; ++round) {
        // Encoders accept any int16_t coefficients.
        const Poly p = TestPoly(rng, round, std::numeric_limits<int16_t>::min(), std::numeric_limits<int16_t>::max());
        const RefPoly ref = ToRef(p);

        Bytes out(POLY_BYTES);
        EncodePoly12(p, out.data());
        FLOW_CHECK(out == RefByteEncode(12, ref));
        FLOW_CHECK(IsReducedPoly12(out.data()));

        out.assign(EncodedSize(DU), 0);
        CompressEncode<DU>(p, out.data());
        FLOW_CHECK(out == RefByteEncode(DU, RefCompressPoly(DU, ref)));

        out.assign(EncodedSize(DV), 0);
        CompressEncode<DV>(p, out.data());
        FLOW_CHECK(out == RefByteEncode(DV, RefCompressPoly(DV, ref)));

        out.assign(SYM_SIZE, 0);
        PolyToMessage(p, out.data());
        FLOW_CHECK(out == RefByteEncode(1, RefCompressPoly(1, ref)));

        // Decoders accept any bytes.
        const Bytes in = rng.Next(POLY_BYTES);
        Poly decoded;
        DecodePoly12(in.data(), decoded);
        FLOW_CHECK(ToRef(decoded) == RefByteDecode(12, in) && InRange(decoded, 0, Q - 1));
        FLOW_CHECK_EQUAL(IsReducedPoly12(in.data()), RefByteEncode(12, RefByteDecode(12, in)) == in);

        DecodeDecompress<DU>(in.data(), decoded);
        FLOW_CHECK(ToRef(decoded) == RefDecompressPoly(DU, RefByteDecode(DU, std::span{in}.first(EncodedSize(DU)))));
        DecodeDecompress<DV>(in.data(), decoded);
        FLOW_CHECK(ToRef(decoded) == RefDecompressPoly(DV, RefByteDecode(DV, std::span{in}.first(EncodedSize(DV)))));
        MessageToPoly(in.data(), decoded);
        FLOW_CHECK(ToRef(decoded) == RefDecompressPoly(1, RefByteDecode(1, std::span{in}.first(SYM_SIZE))));
    }
}

// ---------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------

FLOW_TEST(mlkem_internal, sample_ntt_matches_fips_pseudocode)
{
    test::ForEachMlkemBackend([] {
        // About 1% of polynomials need more than three blocks of SHAKE128
        // output; the test makes sure some of those are among its inputs.
        TestRng rng("FlowCoin ML-KEM test: SampleNTT");
        int beyond_three_blocks = 0;
        for (int round = 0; round < 1000; ++round) {
            const Bytes rho = rng.Next(SYM_SIZE);
            const auto j = static_cast<uint8_t>(round % 3);
            const auto i = static_cast<uint8_t>(round / 3 % 3);
            size_t xof_bytes = 0;
            const RefPoly expected = RefSampleNtt(Seed34(rho, j, i), &xof_bytes);
            Poly a;
            SampleNtt(rho.data(), j, i, a);
            FLOW_CHECK(ToRef(a) == expected && InRange(a, 0, Q - 1));
            beyond_three_blocks += xof_bytes > 3 * SHAKE128::RATE;
        }
        FLOW_CHECK(beyond_three_blocks >= 3);
    });
}

FLOW_TEST(mlkem_internal, sample_poly_cbd_matches_fips_pseudocode)
{
    TestRng rng("FlowCoin ML-KEM test: SamplePolyCBD");
    for (int round = 0; round < 100; ++round) {
        Bytes in = rng.Next(PRF_SIZE);
        if (round < 3) in.assign(PRF_SIZE, round == 0 ? 0x0F : round == 1 ? 0xF0 : 0xFF); // +2, -2, 0
        Poly a;
        SamplePolyCbd2(in.data(), a);
        FLOW_CHECK(ToRef(a) == RefSamplePolyCbd(2, in) && InRange(a, -2, 2));
    }
}

FLOW_TEST(mlkem_internal, batch_width_follows_the_keccak_backend)
{
    test::ForEachKeccakBackend([] {
        const unsigned simd_states = KeccakActiveBackend().simd_states;
        FLOW_CHECK_EQUAL(BatchWidth(), simd_states >= 8 ? 8U : simd_states >= 4 ? 4U : 1U);
    });
    const unsigned default_width = BatchWidth();
    {
        RestoreWidth restore;
        constexpr std::pair<unsigned, unsigned> FORCED[]{{1, 1}, {2, 1}, {4, 4}, {7, 4}, {8, 8}, {64, 8}};
        for (const auto& [forced, width] : FORCED) {
            SetBatchWidthForTesting(forced);
            FLOW_CHECK_EQUAL(BatchWidth(), width);
        }
    }
    FLOW_CHECK_EQUAL(BatchWidth(), default_width);
}

FLOW_TEST(mlkem_internal, matrix_matches_fips_pseudocode_at_every_width)
{
    // The ways of a batch need different numbers of blocks: about 0.7% of
    // the polynomials need a fourth one. The test makes sure that some of
    // its matrices have such an entry.
    TestRng rng("FlowCoin ML-KEM test: matrix");
    RestoreWidth restore;
    int beyond_three_blocks = 0;
    for (int round = 0; round < 200; ++round) {
        const Bytes rho = rng.Next(SYM_SIZE);
        std::array<std::array<RefPoly, K>, K> expected;
        bool beyond = false;
        for (size_t i = 0; i < K; ++i) {
            for (size_t j = 0; j < K; ++j) {
                size_t xof_bytes = 0;
                expected[i][j] = RefSampleNtt(Seed34(rho, j, i), &xof_bytes);
                beyond |= xof_bytes > 3 * SHAKE128::RATE;
            }
        }
        beyond_three_blocks += beyond;
        for (const unsigned width : BATCH_WIDTHS) {
            SetBatchWidthForTesting(width);
            PolyMatrix a, a_transposed;
            SampleMatrix(rho.data(), false, a);
            SampleMatrix(rho.data(), true, a_transposed);
            for (size_t i = 0; i < K; ++i) {
                for (size_t j = 0; j < K; ++j) {
                    FLOW_CHECK(ToRef(a[i][j]) == expected[i][j] && InRange(a[i][j], 0, Q - 1));
                    FLOW_CHECK(ToRef(a_transposed[i][j]) == expected[j][i]);
                }
            }
        }
    }
    FLOW_CHECK(beyond_three_blocks >= 3);
}

FLOW_TEST(mlkem_internal, noise_matches_fips_pseudocode_at_every_width)
{
    // Every count up to two full batches of 8 and a partial one, and the
    // whole range of the counter N. The outputs are written through the
    // pointers, here in reverse memory order.
    TestRng rng("FlowCoin ML-KEM test: noise");
    RestoreWidth restore;
    std::vector<size_t> counts;
    for (size_t count = 1; count <= 17; ++count) counts.push_back(count);
    counts.push_back(256);
    for (const size_t count : counts) {
        const Bytes sigma = rng.Next(SYM_SIZE);
        std::vector<RefPoly> expected(count);
        for (size_t n = 0; n < count; ++n) {
            expected[n] = RefSamplePolyCbd(2, RefPrf(2, sigma, static_cast<uint8_t>(n)));
        }
        for (const unsigned width : BATCH_WIDTHS) {
            SetBatchWidthForTesting(width);
            std::vector<Poly> noise(count);
            std::vector<Poly*> out(count);
            for (size_t n = 0; n < count; ++n) out[n] = &noise[count - 1 - n];
            SampleNoise(sigma.data(), out);
            for (size_t n = 0; n < count; ++n) {
                FLOW_CHECK(ToRef(*out[n]) == expected[n] && InRange(*out[n], -2, 2));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Back ends
// ---------------------------------------------------------------------------
//
// The portable kernels are checked against the FIPS 203 pseudocode above;
// every other back end must give bit-identical results, which is checked
// here, exhaustively where the inputs allow it. Outputs are buffers of the
// exact size, so that the sanitizer builds catch any write past them.

namespace {

/** Run check(backend) for every back end other than the portable one. */
template <typename Check>
void ForEachOptimizedBackend(Check check)
{
    const std::span<const Backend> backends = AvailableBackends();
    for (size_t i = 1; i < backends.size(); ++i) check(backends[i]);
}

const Backend& PortableBackend()
{
    return AvailableBackends().front();
}

bool Same(const Poly& a, const Poly& b)
{
    return std::equal(std::begin(a.coeffs), std::end(a.coeffs), std::begin(b.coeffs));
}

/** Whether encode(backend, out) writes the same n bytes as on the portable back end. */
template <typename Encode>
bool SameEncoding(const Backend& backend, size_t n, Encode encode)
{
    Bytes expected(n), actual(n);
    encode(PortableBackend(), expected.data());
    encode(backend, actual.data());
    return expected == actual;
}

/** Whether decode(backend, in, out) gives the same polynomial as on the portable back end, for exactly the bytes in. */
template <typename Decode>
bool SameDecoding(const Backend& backend, const Bytes& in, Decode decode)
{
    const Bytes exact(in);
    Poly expected, actual;
    decode(PortableBackend(), exact.data(), expected);
    decode(backend, exact.data(), actual);
    return Same(expected, actual);
}

/** 256 polynomials whose coefficients take every int16_t value once. */
std::vector<Poly> EveryInt16()
{
    std::vector<Poly> polys(256);
    for (size_t i = 0; i < polys.size(); ++i) {
        for (size_t j = 0; j < DEGREE; ++j) polys[i].coeffs[j] = static_cast<int16_t>(int32_t(256 * i + j) - 32768);
    }
    return polys;
}

/** ByteEncode_d of the values first, first + 1, ... (mod 2^d), the inputs of a decoder. */
Bytes Counting(unsigned d, uint32_t first)
{
    RefPoly values;
    for (size_t j = 0; j < DEGREE; ++j) values[j] = static_cast<int32_t>((first + j) & ((1u << d) - 1));
    return RefByteEncode(d, values);
}

} // namespace

FLOW_TEST(mlkem_internal, backends_are_listed_and_selected)
{
    const std::span<const Backend> backends = AvailableBackends();
    FLOW_CHECK(!backends.empty() && backends.front().name == "portable");
    for (const Backend& backend : backends.subspan(1)) {
        FLOW_CHECK(backend.name == "avx2" && GetCpuFeatures().avx2);
    }
    FLOW_CHECK(&ActiveBackend() == &backends.back()); // the fastest by default
    FLOW_CHECK(!SelectBackend("unknown"));
    test::ForEachMlkemBackend([] {
        const std::string name{ActiveBackend().name};
        FLOW_CHECK(SelectBackend(name) && ActiveBackend().name == name);
    });
    FLOW_CHECK(&ActiveBackend() == &backends.back());
}

FLOW_TEST(mlkem_internal, backends_match_portable_ntt_and_products)
{
    // The extremes of the documented input bounds come first; for the inner
    // products a and the cache then have opposite signs, then the same.
    TestRng rng("FlowCoin ML-KEM test: back ends, NTT");
    ForEachOptimizedBackend([&](const Backend& backend) {
        for (int round = 0; round < 300; ++round) {
            const Poly x = TestPoly(rng, round, -(Q - 1), Q - 1);
            Poly expected = x, actual = x;
            PortableBackend().ntt(expected);
            backend.ntt(actual);
            FLOW_CHECK(Same(expected, actual));
            expected = x;
            actual = x;
            PortableBackend().inv_ntt_mont(expected);
            backend.inv_ntt_mont(actual);
            FLOW_CHECK(Same(expected, actual));

            PolyVec a, b;
            PolyVecMulCache cache, cache_actual;
            for (size_t j = 0; j < K; ++j) {
                a[j] = TestPoly(rng, round, -(Q - 1), Q - 1);
                b[j] = TestPoly(rng, round, -(Q - 1) / 2, (Q - 1) / 2);
                PortableBackend().compute_mul_cache(b[j], cache[j]);
                backend.compute_mul_cache(b[j], cache_actual[j]);
                FLOW_CHECK(std::equal(std::begin(cache[j].coeffs), std::end(cache[j].coeffs), std::begin(cache_actual[j].coeffs)));
                if (round == 2 || round == 3) {
                    // The cache bound itself, |gamma products| < q, at its ends.
                    for (size_t i = 1; i < DEGREE; i += 2) cache[j].coeffs[i] = static_cast<int16_t>(round == 2 ? -(Q - 1) : Q - 1);
                    for (int16_t& c : a[j].coeffs) c = Q - 1;
                }
            }
            PortableBackend().inner_product_ntt(a.data(), b.data(), cache.data(), expected);
            backend.inner_product_ntt(a.data(), b.data(), cache.data(), actual);
            FLOW_CHECK(Same(expected, actual));
        }
    });
}

FLOW_TEST(mlkem_internal, backends_match_portable_sampling)
{
    TestRng rng("FlowCoin ML-KEM test: back ends, sampling");
    ForEachOptimizedBackend([&](const Backend& backend) {
        // Rejection sampling from every length of buffer up to three blocks
        // and every starting count, on random bytes, on bytes that are
        // all rejected (0xFF) or all accepted (0x00), and on bytes whose
        // even values are rejected and odd ones accepted.
        for (size_t len = 0; len <= 3 * 168; len += 3) {
            for (const size_t start : {size_t{0}, size_t{1}, size_t{100}, size_t{200}, size_t{233}, size_t{240},
                                       size_t{241}, size_t{248}, size_t{255}, size_t{256}}) {
                for (int kind = 0; kind < 4; ++kind) {
                    Bytes buf = rng.Next(len);
                    for (size_t i = 0; i < len && kind > 0; ++i) {
                        buf[i] = kind == 1 ? 0xFF : kind == 2 ? 0x00 : (i % 3 == 2 ? 0x00 : 0xFF);
                    }
                    Poly expected = TestPoly(rng, 2, 0, Q - 1), actual = expected;
                    const size_t n_expected = PortableBackend().rejection_sample(buf.data(), len, expected, start);
                    const size_t n_actual = backend.rejection_sample(buf.data(), len, actual, start);
                    FLOW_CHECK_EQUAL(n_actual, n_expected);
                    FLOW_CHECK(std::equal(expected.coeffs, expected.coeffs + n_expected, actual.coeffs));
                }
            }
        }
        // Binomial sampling: random bytes and the extremes.
        for (int round = 0; round < 200; ++round) {
            Bytes in = rng.Next(PRF_SIZE);
            if (round < 6) in.assign(PRF_SIZE, std::array<uint8_t, 6>{0x00, 0xFF, 0x0F, 0xF0, 0x55, 0x33}[round]);
            Poly expected, actual;
            PortableBackend().sample_poly_cbd2(in.data(), expected);
            backend.sample_poly_cbd2(in.data(), actual);
            FLOW_CHECK(Same(expected, actual));
        }
    });
}

FLOW_TEST(mlkem_internal, backends_match_portable_encoding)
{
    const std::vector<Poly> every_int16 = EveryInt16();
    TestRng rng("FlowCoin ML-KEM test: back ends, encoding");
    ForEachOptimizedBackend([&](const Backend& backend) {
        // Encoders and compression: every int16_t coefficient value.
        for (const Poly& p : every_int16) {
            FLOW_CHECK(SameEncoding(backend, POLY_BYTES, [&](const Backend& b, uint8_t* out) { b.encode_poly12(p, out); }));
            FLOW_CHECK(SameEncoding(backend, EncodedSize(DU), [&](const Backend& b, uint8_t* out) { b.compress_encode_du(p, out); }));
            FLOW_CHECK(SameEncoding(backend, EncodedSize(DV), [&](const Backend& b, uint8_t* out) { b.compress_encode_dv(p, out); }));
            FLOW_CHECK(SameEncoding(backend, SYM_SIZE, [&](const Backend& b, uint8_t* out) { b.poly_to_message(p, out); }));
        }
        // Decoders: every value of each width, then random bytes.
        const auto decode12 = [](const Backend& b, const uint8_t* in, Poly& a) { b.decode_poly12(in, a); };
        const auto decode_du = [](const Backend& b, const uint8_t* in, Poly& a) { b.decode_decompress_du(in, a); };
        const auto decode_dv = [](const Backend& b, const uint8_t* in, Poly& a) { b.decode_decompress_dv(in, a); };
        const auto message = [](const Backend& b, const uint8_t* in, Poly& a) { b.message_to_poly(in, a); };
        for (uint32_t first = 0; first < 4096; first += DEGREE) FLOW_CHECK(SameDecoding(backend, Counting(12, first), decode12));
        for (uint32_t first = 0; first < 1024; first += DEGREE) FLOW_CHECK(SameDecoding(backend, Counting(DU, first), decode_du));
        FLOW_CHECK(SameDecoding(backend, Counting(DV, 0), decode_dv));
        for (int round = 0; round < 100; ++round) {
            FLOW_CHECK(SameDecoding(backend, rng.Next(POLY_BYTES), decode12));
            FLOW_CHECK(SameDecoding(backend, rng.Next(EncodedSize(DU)), decode_du));
            FLOW_CHECK(SameDecoding(backend, rng.Next(EncodedSize(DV)), decode_dv));
            FLOW_CHECK(SameDecoding(backend, rng.Next(SYM_SIZE), message));
        }
        // The modulus check: one value of q - 1, q or 4095 at every position
        // of an encoding of zeros, and every 12-bit value in turn.
        for (size_t pos = 0; pos < DEGREE; ++pos) {
            for (const int32_t value : {Q - 1, int32_t{Q}, 4095}) {
                RefPoly values{};
                values[pos] = value;
                const Bytes exact = RefByteEncode(12, values);
                FLOW_CHECK_EQUAL(backend.is_reduced_poly12(exact.data()), value < Q);
                FLOW_CHECK_EQUAL(PortableBackend().is_reduced_poly12(exact.data()), value < Q);
            }
        }
        for (uint32_t first = 0; first < 4096; first += DEGREE) {
            const Bytes exact = Counting(12, first);
            FLOW_CHECK_EQUAL(backend.is_reduced_poly12(exact.data()), PortableBackend().is_reduced_poly12(exact.data()));
        }
    });
}

// ---------------------------------------------------------------------------
// K-PKE and the KEM
// ---------------------------------------------------------------------------

FLOW_TEST(mlkem_internal, kpke_matches_fips_pseudocode)
{
    test::ForEachMlkemBackend([] {
        TestRng rng("FlowCoin ML-KEM test: K-PKE");
        for (int round = 0; round < 10; ++round) {
            const Bytes d = rng.Next(SYM_SIZE), m = rng.Next(SYM_SIZE), r = rng.Next(SYM_SIZE);
            const auto [ref_ek, ref_dk] = RefPkeKeyGen(d);
            Bytes ek(ENCAPSULATION_KEY_SIZE), dk(POLYVEC_BYTES);
            PkeKeyGen(d.data(), ek.data(), dk.data());
            FLOW_CHECK(ek == ref_ek && dk == ref_dk);

            const Bytes ref_c = RefPkeEncrypt(ref_ek, m, r);
            Bytes c(CIPHERTEXT_SIZE);
            PkeEncrypt(ek.data(), m.data(), r.data(), c.data());
            FLOW_CHECK(c == ref_c);

            Bytes decrypted(SYM_SIZE);
            PkeDecrypt(dk.data(), c.data(), decrypted.data());
            FLOW_CHECK(decrypted == m && RefPkeDecrypt(ref_dk, ref_c) == m);

            // Decryption of arbitrary bytes, as decapsulation does for a forged ciphertext.
            const Bytes noise = rng.Next(CIPHERTEXT_SIZE);
            PkeDecrypt(dk.data(), noise.data(), decrypted.data());
            FLOW_CHECK(decrypted == RefPkeDecrypt(ref_dk, noise));
        }
    });
}

FLOW_TEST(mlkem_internal, kem_matches_fips_pseudocode)
{
    test::ForEachMlkemBackend([] {
        TestRng rng("FlowCoin ML-KEM test: KEM");
        for (int round = 0; round < 10; ++round) {
            const Bytes seed = rng.Next(SEED_SIZE), m = rng.Next(SYM_SIZE);
            const auto [ref_ek, ref_dk] = RefKeyGen(std::span{seed}.first(32), std::span{seed}.last(32));
            std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
            std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
            KeyGenFromSeed(std::span<const uint8_t, SEED_SIZE>{seed}, ek, dk);
            FLOW_CHECK(Bytes(ek.begin(), ek.end()) == ref_ek && Bytes(dk.begin(), dk.end()) == ref_dk);

            const auto [ref_key, ref_c] = RefEncaps(ref_ek, m);
            std::array<uint8_t, CIPHERTEXT_SIZE> c;
            std::array<uint8_t, SHARED_SECRET_SIZE> key;
            FLOW_CHECK(Encapsulate(ek, std::span<const uint8_t, SYM_SIZE>{m}, c, key));
            FLOW_CHECK(Bytes(c.begin(), c.end()) == ref_c && Bytes(key.begin(), key.end()) == ref_key);

            // A valid ciphertext, then one with a changed byte (implicit rejection).
            for (const bool modify : {false, true}) {
                if (modify) {
                    c[static_cast<size_t>(rng.Between(0, int32_t{CIPHERTEXT_SIZE} - 1))] ^= static_cast<uint8_t>(rng.Between(1, 255));
                }
                FLOW_CHECK(Decapsulate(dk, c, key));
                FLOW_CHECK(Bytes(key.begin(), key.end()) == RefDecaps(ref_dk, c));
                FLOW_CHECK_EQUAL(Bytes(key.begin(), key.end()) == ref_key, !modify);
            }
        }
    });
}

FLOW_TEST(mlkem_internal, decapsulation_reduces_unreduced_key_values)
{
    test::ForEachMlkemBackend([] {
        // FIPS 203 decodes keys mod q (ByteDecode_12). Decapsulation, which does
        // not check that the keys it holds are reduced, must do the same: set
        // values of q and above in both halves of a decapsulation key, fix up
        // H(ek), and compare with the reference.
        TestRng rng("FlowCoin ML-KEM test: unreduced keys");
        const Bytes seed = rng.Next(SEED_SIZE);
        std::array<uint8_t, ENCAPSULATION_KEY_SIZE> ek;
        std::array<uint8_t, DECAPSULATION_KEY_SIZE> dk;
        KeyGenFromSeed(std::span<const uint8_t, SEED_SIZE>{seed}, ek, dk);
        for (const size_t offset : {size_t{0}, POLY_BYTES + 3, DK_EK_OFFSET, DK_EK_OFFSET + 2 * POLY_BYTES + 6}) {
            Bytes modified(dk.begin(), dk.end());
            // Coefficient values 0xFFF (from bytes FF and the low nibble of the next).
            modified[offset] = 0xFF;
            modified[offset + 1] |= 0x0F;
            const Bytes h = RefH(std::span{modified}.subspan(DK_EK_OFFSET, ENCAPSULATION_KEY_SIZE));
            std::copy(h.begin(), h.end(), modified.begin() + DK_HASH_OFFSET);
            const Bytes c = rng.Next(CIPHERTEXT_SIZE);
            std::array<uint8_t, SHARED_SECRET_SIZE> key;
            FLOW_CHECK(Decapsulate(std::span<const uint8_t, DECAPSULATION_KEY_SIZE>{modified}, std::span<const uint8_t, CIPHERTEXT_SIZE>{c}, key));
            FLOW_CHECK(Bytes(key.begin(), key.end()) == RefDecaps(modified, c));
        }
    });
}
