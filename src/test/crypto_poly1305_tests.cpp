// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of Poly1305 (src/crypto/poly1305.h): the vectors of RFC 8439 and
// further ones from Bitcoin Core, then every back end against the
// big-number reference of test/util/chacha20poly1305_reference.h, with the
// largest values the arithmetic must hold, and the kernels on their own.

#include <test/util/chacha20poly1305_backends.h>
#include <test/util/chacha20poly1305_reference.h>
#include <test/util/framework.h>
#include <test/util/random.h>

#include <crypto/poly1305.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace flow;
using namespace flow::crypto;

namespace {

using Bytes = std::vector<uint8_t>;
using test::TestRng;

Bytes Hex(std::string_view hex) { return TryParseHex(hex).value(); }

template <size_t N>
std::span<const uint8_t, N> Fixed(const Bytes& bytes)
{
    if (bytes.size() != N) std::abort();
    return std::span<const uint8_t, N>{bytes.data(), N};
}

struct Poly1305Vector {
    const char* label;
    const char* key;
    const char* msg;
    const char* tag;
};

// RFC 8439 (section 2.5.2 and appendix A.3) and the further vectors of
// Bitcoin Core's src/test/crypto_tests.cpp (copyright The Bitcoin Core
// developers, MIT license).
const Poly1305Vector POLY1305_VECTORS[]{
    {"RFC 8439 section 2.5.2",
     "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
     "43727970746f6772617068696320466f72756d2052657365617263682047726f"
     "7570",
     "a8061dc1305136c6c22b8baf0c0127a9"},
    {"RFC 8439 A.3 #1",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000",
     "00000000000000000000000000000000"},
    {"RFC 8439 A.3 #2",
     "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e",
     "416e79207375626d697373696f6e20746f20746865204945544620696e74656e"
     "6465642062792074686520436f6e7472696275746f7220666f72207075626c69"
     "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
     "20496e7465726e65742d4472616674206f722052464320616e6420616e792073"
     "746174656d656e74206d6164652077697468696e2074686520636f6e74657874"
     "206f6620616e204945544620616374697669747920697320636f6e7369646572"
     "656420616e20224945544620436f6e747269627574696f6e222e205375636820"
     "73746174656d656e747320696e636c756465206f72616c2073746174656d656e"
     "747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
     "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361"
     "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c"
     "207768696368206172652061646472657373656420746f",
     "36e5f6b5c5e06070f0efca96227a863e"},
    {"RFC 8439 A.3 #3",
     "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000",
     "416e79207375626d697373696f6e20746f20746865204945544620696e74656e"
     "6465642062792074686520436f6e7472696275746f7220666f72207075626c69"
     "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
     "20496e7465726e65742d4472616674206f722052464320616e6420616e792073"
     "746174656d656e74206d6164652077697468696e2074686520636f6e74657874"
     "206f6620616e204945544620616374697669747920697320636f6e7369646572"
     "656420616e20224945544620436f6e747269627574696f6e222e205375636820"
     "73746174656d656e747320696e636c756465206f72616c2073746174656d656e"
     "747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
     "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361"
     "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c"
     "207768696368206172652061646472657373656420746f",
     "f3477e7cd95417af89a6b8794c310cf0"},
    {"RFC 8439 A.3 #4",
     "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
     "7665730a446964206779726520616e642067696d626c6520696e207468652077"
     "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
     "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
     "4541669a7eaaee61e708dc7cbcc5eb62"},
    {"RFC 8439 A.3 #5",
     "0200000000000000000000000000000000000000000000000000000000000000",
     "ffffffffffffffffffffffffffffffff",
     "03000000000000000000000000000000"},
    {"RFC 8439 A.3 #6",
     "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
     "02000000000000000000000000000000",
     "03000000000000000000000000000000"},
    {"RFC 8439 A.3 #7",
     "0100000000000000000000000000000000000000000000000000000000000000",
     "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff"
     "11000000000000000000000000000000",
     "05000000000000000000000000000000"},
    {"RFC 8439 A.3 #8",
     "0100000000000000000000000000000000000000000000000000000000000000",
     "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe"
     "01010101010101010101010101010101",
     "00000000000000000000000000000000"},
    {"RFC 8439 A.3 #9",
     "0200000000000000000000000000000000000000000000000000000000000000",
     "fdffffffffffffffffffffffffffffff",
     "faffffffffffffffffffffffffffffff"},
    {"RFC 8439 A.3 #10",
     "0100000000000000040000000000000000000000000000000000000000000000",
     "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
     "0000000000000000000000000000000001000000000000000000000000000000",
     "14000000000000005500000000000000"},
    {"RFC 8439 A.3 #11",
     "0100000000000000040000000000000000000000000000000000000000000000",
     "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000"
     "00000000000000000000000000000000",
     "13000000000000000000000000000000"},
    {"Bitcoin Core: poly1305-donna",
     "eea6a7251c1e72916d11c2cb214d3c252539121d8e234e652d651fa4c8cff880",
     "8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a"
     "c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738"
     "b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da"
     "99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74"
     "e355a5",
     "f3ffc7703f9400e52a7dfb4b3d3305d9"},
    {"Bitcoin Core: sparse message, random key #1",
     "6e543496db3cf677592989891ab021f58390feb84fb419fbc7bb516a60bfa302",
     "000000000000000000000094000000000000b07c4300000000002c002600d500"
     "00000000000000000000000000bc58000000000000000000c9000000dd000000"
     "00000000000000d34c000000000000000000000000f9009100000000000000c2"
     "4b0000e900000000000000000000000000000000000e00000027000074000000"
     "0000000003000000000000f1000000000000dce2000000000000003900000000"
     "0000000000000000000000000000000000000000000000520000000000000000"
     "000000000000000000000000009500000000000000000000000000cf00826700"
     "000000a900000000000000000000000000000000000000000079000000000000"
     "0000de0000004c000000000033000000000000000000000000002800aa000000"
     "00003300860000e000000000",
     "7ea80968354d40d9d790b45310caf7f3"},
    {"Bitcoin Core: sparse message, random key #2",
     "f0b659a4f3143d8a1e1dacb9a409fe7e7cd501dfb58b16a2623046c5d337922a",
     "0000005900000000c40000002f00000000000000000000000000000029690000"
     "0000e8000037000000000000000000000000000b000000000000000000000000"
     "000000000000000000000000001800006e0000000000a4000000000000000000"
     "00000000000000004d00000000000000b0000000000000000000005a00000000"
     "0000000000b7c300000000000000540000000000000000000000000a00000000"
     "00005b0000000000000000000000000000000000002d00e70000000000000000"
     "000000000000003400006800d700000000000000000000360000000000000000"
     "00eb000000000000000000000000000000000000000000000000000028000000"
     "37000000000000000000000000000000000000000000000000000000008f0000"
     "000000000000000000000000",
     "0e410fa9d7a40ac582e77546be9a72bb"},
};

std::array<uint8_t, 16> Tag(std::span<const uint8_t, 32> key, std::span<const uint8_t> msg)
{
    std::array<uint8_t, 16> tag;
    Poly1305{key}.Update(msg).Finalize(tag);
    return tag;
}

/** The tag with msg given to Update in random pieces, empty ones too. */
std::array<uint8_t, 16> TagInPieces(TestRng& rng, std::span<const uint8_t, 32> key, std::span<const uint8_t> msg,
                                    size_t max_piece)
{
    Poly1305 poly{key};
    for (size_t pos = 0; pos < msg.size();) {
        const size_t n = std::min(msg.size() - pos, rng.Below(max_piece + 1));
        poly.Update(msg.subspan(pos, n));
        pos += n;
    }
    std::array<uint8_t, 16> tag;
    poly.Finalize(tag);
    return tag;
}

struct Case {
    Bytes key;
    Bytes msg;
    std::array<uint8_t, 16> tag;
};

/** The accumulator of a state as a number. */
test::ref::Num Accumulator(const Poly1305State& st)
{
    test::ref::Num h;
    h.w[0] = static_cast<uint32_t>(st.h[0]);
    h.w[1] = static_cast<uint32_t>(st.h[0] >> 32);
    h.w[2] = static_cast<uint32_t>(st.h[1]);
    h.w[3] = static_cast<uint32_t>(st.h[1] >> 32);
    h.w[4] = static_cast<uint32_t>(st.h[2]);
    h.w[5] = static_cast<uint32_t>(st.h[2] >> 32);
    return h;
}

} // namespace

FLOW_TEST(poly1305, reference_matches_vectors)
{
    for (const Poly1305Vector& v : POLY1305_VECTORS) {
        const Bytes key = Hex(v.key), msg = Hex(v.msg);
        FLOW_CHECK_EQUAL(HexStr(test::ref::Poly1305(Fixed<32>(key), msg)), std::string{v.tag});
    }
}

FLOW_TEST(poly1305, vectors)
{
    test::ForEachPoly1305Backend([] {
        TestRng rng("FlowCoin Poly1305 test: vector splits");
        for (const Poly1305Vector& v : POLY1305_VECTORS) {
            const Bytes key = Hex(v.key), msg = Hex(v.msg);
            FLOW_CHECK_EQUAL(HexStr(Tag(Fixed<32>(key), msg)), std::string{v.tag});
            // As in Bitcoin Core: up to nine random pieces, ten times each.
            for (int splits = 0; splits < 10; ++splits) {
                for (int iter = 0; iter < 10; ++iter) {
                    Poly1305 poly{Fixed<32>(key)};
                    std::span<const uint8_t> rest{msg};
                    for (int piece = 0; piece < splits; ++piece) {
                        const size_t n = rng.Below(rest.size() + 1);
                        poly.Update(rest.first(n));
                        rest = rest.subspan(n);
                    }
                    std::array<uint8_t, 16> tag;
                    poly.Update(rest).Finalize(tag);
                    FLOW_CHECK_EQUAL(HexStr(tag), std::string{v.tag});
                }
            }
        }
    });
}

FLOW_TEST(poly1305, mac_of_macs)
{
    // From poly1305-donna, by way of Bitcoin Core: the tag of the tags of
    // messages of 0 to 255 bytes, each byte of message and key its length.
    test::ForEachPoly1305Backend([] {
        const Bytes total_key = Hex("01020304050607fffefdfcfbfaf9ffffffffffffffffffffffffffff00000000");
        Poly1305 total{Fixed<32>(total_key)};
        for (size_t i = 0; i < 256; ++i) {
            const Bytes key(32, static_cast<uint8_t>(i)), msg(i, static_cast<uint8_t>(i));
            total.Update(Tag(Fixed<32>(key), msg));
        }
        std::array<uint8_t, 16> tag;
        total.Finalize(tag);
        FLOW_CHECK_EQUAL(HexStr(tag), "64afe2e8d6ad7bbdd287f97c44623d39");
    });
}

FLOW_TEST(poly1305, matches_reference)
{
    // Random keys and messages, every length to 33 blocks and some longer
    // ones, in one call and in random pieces. The AVX2 kernel takes over at
    // 16 blocks per call and leaves the last count % 4 blocks to the
    // portable code.
    TestRng rng("FlowCoin Poly1305 test: reference");
    std::vector<Case> cases;
    std::vector<size_t> lengths;
    for (size_t len = 0; len <= 16 * 33 + 1; ++len) lengths.push_back(len);
    for (const size_t len : {1000, 4095, 4096, 4097, 10000}) lengths.push_back(len);
    for (const size_t len : lengths) {
        Case c{rng.Next(32), rng.Next(len), {}};
        c.tag = test::ref::Poly1305(Fixed<32>(c.key), c.msg);
        cases.push_back(std::move(c));
    }
    test::ForEachPoly1305Backend([&] {
        TestRng pieces("FlowCoin Poly1305 test: reference pieces");
        for (const Case& c : cases) {
            FLOW_CHECK(Tag(Fixed<32>(c.key), c.msg) == c.tag);
            FLOW_CHECK(TagInPieces(pieces, Fixed<32>(c.key), c.msg, 40) == c.tag);
            FLOW_CHECK(TagInPieces(pieces, Fixed<32>(c.key), c.msg, 600) == c.tag);
        }
    });
}

FLOW_TEST(poly1305, extreme_values)
{
    // The largest r and s, messages of bytes 0xff that keep the accumulator
    // at its largest, and r = 0, s = 0, at every block count to 70.
    std::vector<Case> cases;
    for (const uint8_t r_byte : {0xff, 0x00}) {
        for (const uint8_t s_byte : {0xff, 0x00}) {
            Bytes key(32, s_byte);
            std::fill(key.begin(), key.begin() + 16, r_byte);
            for (size_t blocks = 0; blocks <= 70; ++blocks) {
                for (const size_t extra : {0, 15}) {
                    Case c{key, Bytes(16 * blocks + extra, 0xff), {}};
                    c.tag = test::ref::Poly1305(Fixed<32>(c.key), c.msg);
                    cases.push_back(std::move(c));
                }
            }
        }
    }
    test::ForEachPoly1305Backend([&] {
        for (const Case& c : cases) FLOW_CHECK(Tag(Fixed<32>(c.key), c.msg) == c.tag);
    });
}

FLOW_TEST(poly1305, kernels)
{
    // Each kernel on its own, from accumulators up to the largest the state
    // allows (h < 2^130 + 2^128, h[2] <= 4) and with the largest r: the
    // result is h = (h + block) r for each block, mod p as the reference
    // computes it, and within the bound again. Calls of 32 blocks and more
    // are also split in two, to use the powers of r kept in the state.
    TestRng rng("FlowCoin Poly1305 test: kernels");
    const test::ref::Num p = test::ref::Poly1305Prime();
    for (int iter = 0; iter < 160; ++iter) {
        const size_t count = iter < 80 ? static_cast<size_t>(iter) : 16 + rng.Below(200);
        Bytes key = rng.Next(32);
        if (iter % 3 == 0) std::fill(key.begin(), key.begin() + 16, 0xff);
        const test::ref::Num r = test::ref::Poly1305R(Fixed<32>(key));

        Poly1305State st;
        st.r[0] = uint64_t{r.w[0]} | uint64_t{r.w[1]} << 32;
        st.r[1] = uint64_t{r.w[2]} | uint64_t{r.w[3]} << 32;
        if (iter % 4 == 0) {
            st.h[0] = st.h[1] = ~uint64_t{0};
            st.h[2] = 4;
        } else if (iter % 4 != 1) {
            st.h[0] = rng.Word64();
            st.h[1] = rng.Word64();
            st.h[2] = rng.Below(5);
        }
        const Bytes blocks = iter % 2 == 0 ? Bytes(16 * count, 0xff) : rng.Next(16 * count);

        test::ref::Num expected = Accumulator(st);
        for (size_t i = 0; i < count; ++i) {
            uint8_t block[17];
            std::copy(blocks.begin() + 16 * i, blocks.begin() + 16 * i + 16, block);
            block[16] = 1;
            expected = test::ref::Mod(test::ref::Mul(r, test::ref::Add(expected, test::ref::NumFromBytes(block))), p);
        }
        expected = test::ref::Mod(expected, p);

        const size_t split = count >= 32 ? 16 + rng.Below(count - 31) : count;
        for (const Poly1305Backend& backend : Poly1305AvailableBackends()) {
            for (const bool in_two_calls : {false, true}) {
                if (in_two_calls && split == count) continue;
                Poly1305State s = st;
                if (in_two_calls) {
                    backend.blocks(s, blocks.data(), split);
                    FLOW_CHECK(s.h[2] <= 4);
                    backend.blocks(s, blocks.data() + 16 * split, count - split);
                } else {
                    backend.blocks(s, blocks.data(), count);
                }
                FLOW_CHECK(s.h[2] <= 4);
                FLOW_CHECK(test::ref::Mod(Accumulator(s), p).w == expected.w);
            }
        }
    }
}
