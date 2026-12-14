// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of ChaCha20 and BIP 324's FSChaCha20 (src/crypto/chacha20.h): the
// vectors of RFC 8439 and further ones from Bitcoin Core, then every back
// end against the reference of test/util/chacha20poly1305_reference.h at
// random positions, lengths and splits, and the kernels on their own.

#include <test/util/chacha20poly1305_backends.h>
#include <test/util/chacha20poly1305_reference.h>
#include <test/util/framework.h>
#include <test/util/random.h>

#include <crypto/chacha20.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <utility>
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

Bytes Xor(std::span<const uint8_t> a, std::span<const uint8_t> b)
{
    Bytes out(a.begin(), a.end());
    for (size_t i = 0; i < out.size(); ++i) out[i] ^= b[i];
    return out;
}

struct ChaCha20Vector {
    const char* label;
    const char* key;
    const char* nonce;
    uint32_t counter;
    /** Empty for a keystream vector. */
    const char* input;
    const char* output;
};

// RFC 8439 (sections 2.3.2 and 2.4.2, appendices A.1, A.2 and A.4) and the
// further vectors of Bitcoin Core's src/test/crypto_tests.cpp (copyright The
// Bitcoin Core developers, MIT license). Bitcoin Core writes the nonce as the
// numbers of LE32 || LE64; here it is in bytes.
const ChaCha20Vector CHACHA20_VECTORS[]{
    {"RFC 8439 section 2.3.2",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000090000004a00000000", 1U,
     "",
     "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
     "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"},
    {"RFC 8439 section 2.4.2",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000000000004a00000000", 1U,
     "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
     "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
     "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
     "637265656e20776f756c642062652069742e",
     "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
     "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
     "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
     "5af90bbf74a35be6b40b8eedf2785e42874d"},
    {"RFC 8439 A.1 #1",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 0U,
     "",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
     "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"},
    {"RFC 8439 A.1 #2",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 1U,
     "",
     "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
     "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"},
    {"RFC 8439 A.1 #3",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000000", 1U,
     "",
     "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a"
     "8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0"},
    {"RFC 8439 A.1 #4",
     "00ff000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 2U,
     "",
     "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca"
     "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096"},
    {"RFC 8439 A.1 #5",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000002", 0U,
     "",
     "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c7"
     "8a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d"},
    {"RFC 8439 A.2 #1",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 0U,
     "0000000000000000000000000000000000000000000000000000000000000000"
     "0000000000000000000000000000000000000000000000000000000000000000",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
     "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"},
    {"RFC 8439 A.2 #2",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000002", 1U,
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
     "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec"
     "2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d"
     "4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950"
     "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a"
     "d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d"
     "c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b"
     "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c"
     "cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b"
     "c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f"
     "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6"
     "98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab"
     "7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221"},
    {"RFC 8439 A.2 #3",
     "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000000000000000002", 42U,
     "2754776173206272696c6c69672c20616e642074686520736c6974687920746f"
     "7665730a446964206779726520616e642067696d626c6520696e207468652077"
     "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
     "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
     "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf"
     "166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb"
     "f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
     "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1"},
    {"RFC 8439 A.4 #1",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000", 0U,
     "",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"},
    {"RFC 8439 A.4 #2",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000002", 0U,
     "",
     "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739"},
    {"RFC 8439 A.4 #3",
     "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000000000000000002", 0U,
     "",
     "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae"},
    {"Bitcoin Core: the keystream of section 2.4.2",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000000000004a00000000", 1U,
     "",
     "224f51f3401bd9e12fde276fb8631ded8c131f823d2c06e27e4fcaec9ef3cf78"
     "8a3b0aa372600a92b57974cded2b9334794cba40c63e34cdea212c4cf07d41b7"
     "69a6749f3f630f4122cafe28ec4dc47e26d4346d70b98c73f3e9c53ac40c5945"
     "398b6eda1a832c89c167eacd901d7e2bf363"},
    {"Bitcoin Core: draft-agl-tls-chacha20poly1305-04 section 7 #2",
     "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000000", 0U,
     "",
     "4540f05a9f1fb296d7736e7b208e3c96eb4fe1834688d2604f450952ed432d41"
     "bbe2a0b6ea7566d2a5d1e7e20d42af2c53d792b1c43fea817e9ad275ae546963"},
    {"Bitcoin Core: draft-agl-tls-chacha20poly1305-04 section 7 #3",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000001", 0U,
     "",
     "de9cba7bf3d69ef5e786dc63973f653a0b49e015adbff7134fcb7df137821031"
     "e85a050278a7084527214f73efc7fa5b5277062eb7a0433e445f41e3"},
    {"Bitcoin Core: draft-agl-tls-chacha20poly1305-04 section 7 #4",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000100000000000000", 0U,
     "",
     "ef3fdfd6c61578fbf5cf35bd3dd33b8009631634d21e42ac33960bd138e50d32"
     "111e4caf237ee53ca8ad6426194a88545ddc497a0b466e7d6bbdb0041b2f586b"},
    {"Bitcoin Core: draft-agl-tls-chacha20poly1305-04 section 7 #5",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "000000000001020304050607", 0U,
     "",
     "f798a189f195e66982105ffb640bb7757f579da31602fc93ec01ac56f85ac3c1"
     "34a4547b733b46413042c9440049176905d3be59ea1c53f15916155c2be8241a"
     "38008b9a26bc35941e2444177c8ade6689de95264986d95889fb60e84629c9bd"
     "9a5acb1cc118be563eb9b3a4a472f82e09a7e778492b562ef7130e88dfe031c7"
     "9db9d4f7c7a899151b9a475032b63fc385245fe054e3dd5a97a5f576fe064025"
     "d3ce042c566ab2c507b138db853e3d6959660996546cc9c4a6eafdc777c040d7"
     "0eaf46f76dad3979e5c5360c3317166a1c894c94a371876a94df7628fe4eaaf2"
     "ccb27d5aaae0ad7ad0f9d4b6ad3b54098746d4524d38407a6deb3ab78fab78c9"},
    {"Bitcoin Core: the block counter wraps into the nonce",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "0000000078563412efbeadde", 4294967295U,
     "",
     "2d292c880513397b91221c3a647cfb0765a4815894715f411e3df5e0dd0ba9df"
     "fd565dea5addbdb914208fde7950f23e0385f9a727143f6a6ac51d84b1c0fb3e"
     "2e3b00b63d6841a1cc6d1538b1d3a74bef1eb2f54c7b7281e36e484dba89b351"
     "c8f572617e61e342879f211b0e4c515df50ea9d0771518fad96cd0baee62deb6"},
};

struct FSChaCha20Vector {
    const char* key;
    uint32_t rekey_interval;
    const char* plain;
    /** The encryption of plain as the first chunk after the first rekeying. */
    const char* after_rekey;
};

// From Bitcoin Core's src/test/crypto_tests.cpp (MIT license).
const FSChaCha20Vector FSCHACHA20_VECTORS[]{
    {"0000000000000000000000000000000000000000000000000000000000000000",
     256U,
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "a93df4ef03011f3db95f60d996e1785df5de38fc39bfcb663a47bb5561928349"},
    {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     5U,
     "01",
     "ea"},
    {"8ec4c3ccdaea336bdeb245636970be01266509b33f3d2642504eaf412206207a",
     4096U,
     "e93fdb5c762804b9a706816aca31e35b11d2aa3080108ef46a5b1f1508819c0a",
     "8bfaa4eacff308fdb4a94a5ff25bd9d0c1f84b77f81239f67ff39d6e1ac280c9"},
};

/** The ChaCha20 state of RFC 8439 section 2.3, as the kernels take it. */
std::array<uint32_t, 16> KernelInput(std::span<const uint8_t, 32> key, uint32_t counter,
                                     std::span<const uint8_t, 12> nonce)
{
    std::array<uint32_t, 16> input{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (size_t i = 0; i < 8; ++i) input[4 + i] = test::ref::Load32(key.data() + 4 * i);
    input[12] = counter;
    for (size_t i = 0; i < 3; ++i) input[13 + i] = test::ref::Load32(nonce.data() + 4 * i);
    return input;
}

} // namespace

FLOW_TEST(chacha20, reference_matches_vectors)
{
    for (const ChaCha20Vector& v : CHACHA20_VECTORS) {
        const Bytes key = Hex(v.key), nonce = Hex(v.nonce), input = Hex(v.input);
        const size_t len = std::string_view{v.output}.size() / 2;
        const Bytes out = input.empty()
                              ? test::ref::ChaCha20Stream(Fixed<32>(key), Fixed<12>(nonce), v.counter, len)
                              : test::ref::ChaCha20Encrypt(Fixed<32>(key), Fixed<12>(nonce), v.counter, input);
        FLOW_CHECK_EQUAL(HexStr(out), std::string{v.output});
    }
}

FLOW_TEST(chacha20, vectors)
{
    test::ForEachChaCha20Backend([] {
        TestRng rng("FlowCoin ChaCha20 test: vector splits");
        for (const ChaCha20Vector& v : CHACHA20_VECTORS) {
            const Bytes key = Hex(v.key), nonce = Hex(v.nonce), input = Hex(v.input);
            const std::string expected{v.output};
            const size_t len = expected.size() / 2;
            const bool keystream = input.empty();
            ChaCha20 chacha20{Fixed<32>(key)};
            const auto run = [&](size_t pos, size_t n, Bytes& out) {
                const std::span<uint8_t> o = std::span{out}.subspan(pos, n);
                if (keystream) {
                    chacha20.Keystream(o);
                } else {
                    chacha20.Crypt(std::span{input}.subspan(pos, n), o);
                }
            };

            // In one call.
            Bytes out(len);
            chacha20.Seek(Fixed<12>(nonce), v.counter);
            run(0, len, out);
            FLOW_CHECK_EQUAL(HexStr(out), expected);

            // In three pieces of random lengths, ten times over.
            for (int i = 0; i < 10; ++i) {
                const size_t a = rng.Below(len + 1), b = rng.Below(len + 1 - a);
                std::fill(out.begin(), out.end(), 0);
                chacha20.Seek(Fixed<12>(nonce), v.counter);
                run(0, a, out);
                run(a, b, out);
                run(a + b, len - a - b, out);
                FLOW_CHECK_EQUAL(HexStr(out), expected);
            }
            if (keystream) continue;

            // The keystream XORed by hand, and the encryption in place.
            chacha20.Seek(Fixed<12>(nonce), v.counter);
            chacha20.Keystream(out);
            FLOW_CHECK_EQUAL(HexStr(Xor(out, input)), expected);
            out = input;
            chacha20.Seek(Fixed<12>(nonce), v.counter);
            chacha20.Crypt(out, out);
            FLOW_CHECK_EQUAL(HexStr(out), expected);
        }
    });
}

FLOW_TEST(chacha20, matches_reference)
{
    // Random keys, nonces, positions and lengths, processed in random
    // pieces (empty ones too). A quarter of the streams start in the last
    // blocks before the counter wraps, some with the first nonce word about
    // to wrap as well.
    test::ForEachChaCha20Backend([] {
        TestRng rng("FlowCoin ChaCha20 test: reference");
        for (int iter = 0; iter < 400; ++iter) {
            const Bytes key = rng.Next(32);
            Bytes nonce = rng.Next(12);
            uint32_t counter = rng.Word();
            if (iter % 4 == 0) {
                counter = 0xffffffff - static_cast<uint32_t>(rng.Below(20));
                if (iter % 8 == 0) std::fill(nonce.begin(), nonce.begin() + 4, 0xff);
            } else if (iter % 4 == 1) {
                counter = static_cast<uint32_t>(rng.Below(3));
            }
            const size_t len = iter % 10 == 0 ? rng.Below(64 * 40) : rng.Below(300);
            const bool keystream = iter % 3 == 0;
            const Bytes input = keystream ? Bytes(len) : rng.Next(len);
            const Bytes expected = test::ref::ChaCha20Encrypt(Fixed<32>(key), Fixed<12>(nonce), counter, input);

            ChaCha20 chacha20{Fixed<32>(key)};
            chacha20.Seek(Fixed<12>(nonce), counter);
            Bytes out(len);
            const size_t max_piece = len < 200 ? 70 : 600;
            for (size_t pos = 0; pos < len;) {
                const size_t n = std::min(len - pos, rng.Below(max_piece));
                const std::span<uint8_t> o = std::span{out}.subspan(pos, n);
                if (keystream) {
                    chacha20.Keystream(o);
                } else {
                    chacha20.Crypt(std::span{input}.subspan(pos, n), o);
                }
                pos += n;
            }
            FLOW_CHECK(out == expected);
        }
    });
}

FLOW_TEST(chacha20, counter_carries_into_nonce)
{
    // After block 2^32 - 1 of a nonce comes block 0 of the nonce whose first
    // word is one more; that word wraps without carrying further. Kernel
    // calls must stop at the wrap, also when it falls inside a group of
    // eight blocks or inside a partly used block.
    TestRng rng("FlowCoin ChaCha20 test: counter wrap");
    const Bytes key = rng.Next(32);
    test::ForEachChaCha20Backend([&] {
        for (const uint32_t first : {7U, 0xffffffffU}) {
            const ChaCha20Nonce nonce = MakeChaCha20Nonce(first, 0x0123456789abcdef);
            const ChaCha20Nonce next = MakeChaCha20Nonce(first + 1, 0x0123456789abcdef);
            Bytes expected;
            for (uint32_t counter = 0xfffffffb; counter != 0; ++counter) {
                const auto block = test::ref::ChaCha20Block(Fixed<32>(key), counter, nonce);
                expected.insert(expected.end(), block.begin(), block.end());
            }
            for (uint32_t counter = 0; counter < 16; ++counter) {
                const auto block = test::ref::ChaCha20Block(Fixed<32>(key), counter, next);
                expected.insert(expected.end(), block.begin(), block.end());
            }
            expected.resize(expected.size() - 54);

            ChaCha20 chacha20{Fixed<32>(key)};
            Bytes out(expected.size());
            chacha20.Seek(nonce, 0xfffffffb);
            chacha20.Keystream(out);
            FLOW_CHECK(out == expected);
            for (const size_t first_piece : {100, 320, 321, 383, 384}) {
                std::fill(out.begin(), out.end(), 0);
                chacha20.Seek(nonce, 0xfffffffb);
                chacha20.Keystream(std::span{out}.first(first_piece));
                chacha20.Keystream(std::span{out}.subspan(first_piece));
                FLOW_CHECK(out == expected);
            }
        }
    });
}

FLOW_TEST(chacha20, kernels)
{
    // Each kernel on its own, for every count up to 20 blocks: keystream,
    // XOR and in place, from a random counter and from the last counter
    // values. Nothing around the output is written and the state is not
    // changed.
    TestRng rng("FlowCoin ChaCha20 test: kernels");
    constexpr size_t GUARD{64};
    for (const ChaCha20Backend& backend : ChaCha20AvailableBackends()) {
        for (size_t count = 0; count <= 20; ++count) {
            for (const bool at_end : {false, true}) {
                const Bytes key = rng.Next(32), nonce = rng.Next(12);
                const uint32_t counter =
                    at_end ? static_cast<uint32_t>((uint64_t{1} << 32) - count) : rng.Word() >> 1;
                const std::array<uint32_t, 16> input = KernelInput(Fixed<32>(key), counter, Fixed<12>(nonce));
                Bytes keystream;
                for (size_t n = 0; n < count; ++n) {
                    const auto block = test::ref::ChaCha20Block(Fixed<32>(key), counter + static_cast<uint32_t>(n),
                                                                Fixed<12>(nonce));
                    keystream.insert(keystream.end(), block.begin(), block.end());
                }
                const Bytes in = rng.Next(64 * count);
                const Bytes xored = Xor(keystream, in);

                for (const int mode : {0, 1, 2}) { // keystream, XOR, in place
                    Bytes buffer(GUARD + 64 * count + GUARD, 0xa5);
                    uint8_t* const out = buffer.data() + GUARD;
                    std::copy(in.begin(), in.end(), out);
                    const std::array<uint32_t, 16> state = input;
                    backend.blocks(state.data(), mode == 0 ? nullptr : mode == 1 ? in.data() : out, out, count);
                    FLOW_CHECK(std::equal(out, out + 64 * count, (mode == 0 ? keystream : xored).begin()));
                    const auto untouched = [](uint8_t b) { return b == 0xa5; };
                    FLOW_CHECK(std::all_of(buffer.begin(), buffer.begin() + GUARD, untouched));
                    FLOW_CHECK(std::all_of(buffer.end() - GUARD, buffer.end(), untouched));
                    FLOW_CHECK(state == input);
                }
            }
        }
    }
}

FLOW_TEST(chacha20, midblock)
{
    // As in Bitcoin Core: pieces of 5, 7 and 52 bytes are one block.
    const Bytes key(32, 0);
    test::ForEachChaCha20Backend([&] {
        ChaCha20 chacha20{Fixed<32>(key)};
        Bytes block(64), pieces(64);
        chacha20.Keystream(block);
        chacha20 = ChaCha20{Fixed<32>(key)};
        chacha20.Keystream(std::span{pieces}.first(5));
        chacha20.Keystream(std::span{pieces}.subspan(5, 7));
        chacha20.Keystream(std::span{pieces}.subspan(12));
        FLOW_CHECK(pieces == block);
    });
}

FLOW_TEST(chacha20, seek_set_key_and_copy)
{
    // Seek and SetKey restart the stream exactly, with nothing of the block
    // in use before; a copy goes on from where the original is.
    TestRng rng("FlowCoin ChaCha20 test: restarts");
    const Bytes key1 = rng.Next(32), key2 = rng.Next(32);
    const ChaCha20Nonce nonce = MakeChaCha20Nonce(5, 6);
    const ChaCha20Nonce zero_nonce{};
    test::ForEachChaCha20Backend([&] {
        ChaCha20 chacha20{Fixed<32>(key1)};
        Bytes out(100);
        chacha20.Keystream(std::span{out}.first(37));
        chacha20.Seek(nonce, 3);
        chacha20.Keystream(out);
        FLOW_CHECK(out == test::ref::ChaCha20Stream(Fixed<32>(key1), nonce, 3, 100));

        chacha20.Keystream(std::span{out}.first(5));
        chacha20.SetKey(Fixed<32>(key2));
        chacha20.Keystream(out);
        const Bytes stream = test::ref::ChaCha20Stream(Fixed<32>(key2), zero_nonce, 0, 280);
        FLOW_CHECK(std::equal(out.begin(), out.end(), stream.begin()));

        chacha20.Keystream(std::span{out}.first(30));
        ChaCha20 copy{chacha20};
        Bytes a(150), b(150);
        chacha20.Keystream(a);
        copy.Keystream(b);
        FLOW_CHECK(a == b);
        FLOW_CHECK(std::equal(a.begin(), a.end(), stream.begin() + 130));
    });
}

FLOW_TEST(chacha20, long_stream)
{
    // One call over 1 MiB and a bit: many groups of eight blocks, then a tail.
    TestRng rng("FlowCoin ChaCha20 test: long stream");
    const Bytes key = rng.Next(32), input = rng.Next((size_t{1} << 20) + 13);
    const ChaCha20Nonce nonce = MakeChaCha20Nonce(1, 2);
    const Bytes expected = test::ref::ChaCha20Encrypt(Fixed<32>(key), nonce, 9, input);
    test::ForEachChaCha20Backend([&] {
        ChaCha20 chacha20{Fixed<32>(key)};
        chacha20.Seek(nonce, 9);
        Bytes out = input;
        chacha20.Crypt(out, out);
        FLOW_CHECK(out == expected);
    });
}

FLOW_TEST(fschacha20, vectors)
{
    // As in Bitcoin Core: rekey_interval chunks are plain ChaCha20, the next
    // one is not, and it is ChaCha20 rekeyed by hand.
    test::ForEachChaCha20Backend([] {
        for (const FSChaCha20Vector& v : FSCHACHA20_VECTORS) {
            const Bytes key = Hex(v.key), plain = Hex(v.plain);
            FSChaCha20 fs{Fixed<32>(key), v.rekey_interval};
            ChaCha20 chacha20{Fixed<32>(key)};
            Bytes fs_out(plain.size()), out(plain.size());
            for (uint32_t i = 0; i < v.rekey_interval; ++i) {
                fs.Crypt(plain, fs_out);
                chacha20.Crypt(plain, out);
                FLOW_CHECK(fs_out == out);
            }
            fs.Crypt(plain, fs_out);
            ChaCha20 rekeyed{chacha20};
            chacha20.Crypt(plain, out);
            FLOW_CHECK(fs_out != out);

            std::array<uint8_t, 32> new_key;
            rekeyed.Keystream(new_key);
            rekeyed.SetKey(new_key);
            rekeyed.Seek(MakeChaCha20Nonce(0, 1), 0);
            rekeyed.Crypt(plain, out);
            FLOW_CHECK(fs_out == out);
            FLOW_CHECK_EQUAL(HexStr(fs_out), std::string{v.after_rekey});
        }
    });
}

FLOW_TEST(fschacha20, matches_reference)
{
    // Each run of rekey_interval chunks is one stream, from block 0 of the
    // nonce LE32(0) || LE64(rekeyings so far) under the current key; the 32
    // bytes after the chunks are the next key, and the rest of their block
    // is not used.
    test::ForEachChaCha20Backend([] {
        TestRng rng("FlowCoin FSChaCha20 test: reference");
        const std::pair<size_t, uint32_t> cases[]{{3, 224}, {5, 7}, {64, 3}, {100, 2}, {1, 1}};
        for (const auto& [chunk_len, interval] : cases) {
            Bytes key = rng.Next(32);
            FSChaCha20 fs{Fixed<32>(key), interval};
            for (uint64_t rekeyings = 0; rekeyings < 4; ++rekeyings) {
                const Bytes stream = test::ref::ChaCha20Stream(Fixed<32>(key), MakeChaCha20Nonce(0, rekeyings), 0,
                                                               interval * chunk_len + 32);
                for (uint32_t i = 0; i < interval; ++i) {
                    const Bytes plain = rng.Next(chunk_len);
                    Bytes out(chunk_len);
                    fs.Crypt(plain, out);
                    FLOW_CHECK(out == Xor(plain, std::span{stream}.subspan(i * chunk_len, chunk_len)));
                }
                key.assign(stream.end() - 32, stream.end());
            }
        }
    });
}
