// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Tests of AEAD_CHACHA20_POLY1305 and BIP 324's FSChaCha20Poly1305
// (src/crypto/chacha20poly1305.h): the vectors of RFC 8439, Bitcoin Core and
// BIP 324, every combination of back ends against the reference of
// test/util/chacha20poly1305_reference.h, and forgeries.

#include <test/data/bip324_packets.h>
#include <test/util/chacha20poly1305_backends.h>
#include <test/util/chacha20poly1305_reference.h>
#include <test/util/framework.h>
#include <test/util/random.h>

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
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

bool AllZero(std::span<const uint8_t> bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
}

struct AeadVector {
    const char* label;
    const char* key;
    const char* nonce;
    const char* aad;
    const char* plain;
    /** The ciphertext followed by the tag. */
    const char* cipher;
};

// RFC 8439 (section 2.8.2 and appendix A.5) and the further vectors of
// Bitcoin Core's src/test/crypto_tests.cpp (copyright The Bitcoin Core
// developers, MIT license).
const AeadVector AEAD_VECTORS[]{
    {"RFC 8439 section 2.8.2",
     "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "070000004041424344454647",
     "50515253c0c1c2c3c4c5c6c7",
     "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
     "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
     "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
     "637265656e20776f756c642062652069742e",
     "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
     "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
     "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
     "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060"
     "0691"},
    {"RFC 8439 A.5",
     "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000102030405060708",
     "f33388860000000000004e91",
     "496e7465726e65742d4472616674732061726520647261667420646f63756d65"
     "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
     "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
     "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
     "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
     "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
     "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
     "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
     "726573732e2fe2809d",
     "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
     "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
     "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
     "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
     "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
     "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
     "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
     "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
     "a6ad5cb4022b02709beead9d67890cbb22392336fea1851f38"},
    {"Bitcoin Core: plaintext a multiple of 16 bytes",
     "72ddc73f07101282bbbcf853b9012a9f9695fc5d36b303a97fd0845d0314e0c3",
     "5fb7323424407feb375558b3",
     "",
     "8d2d6a8befd9716fab35819eaac83b33269afb9f1a00fddf66095a6c0cd91951"
     "a6b7ad3db580be0674c3f0b55f618e34",
     "f760b8224fb2a317b1b07875092606131232a5b86ae142df5df1c846a7f6341a"
     "f2564483dd77f836be45e6230808ffe402a6f0a3e8be074b3d1f4ea8a7b09451"},
    {"Bitcoin Core: aad a multiple of 16 bytes",
     "77adda51d6730b9ad6c995658cbd49f581b2547e7c0c08fcc24ceec797461021",
     "88da901fa47144f83efada75",
     "36970d8a704c065de16250c18033de5a400520ac1b5842b24551e5823a3314f3"
     "946285171e04a81ebfbe3566e312e74ab80e94c7dd2ff4e10de0098a58d0f503",
     "",
     "aaae5bb81e8407c94b2ae86ae0c7efbe"},
};

struct FSAeadVector {
    const char* key;
    /** The number of packets before this one. */
    uint64_t packet;
    const char* aad;
    const char* plain;
    const char* cipher;
};

// From Bitcoin Core's src/test/crypto_tests.cpp (MIT license); rekeyed every 224 packets.
const FSAeadVector FSAEAD_VECTORS[]{
    {"5c9e1c3951a74fba66708bf9d2c217571684556b6a6a3573bff2847d38612654",
     500U,
     "786cb9b6ebf44288974cf0",
     "d6a4cb04ef0f7c09c1866ed29dc24d820e75b0491032a51b4c3366f9ca35c19e"
     "a3047ec6be9d45f9637b63e1cf9eb4c2523a5aab7b851ebeba87199db0e839cf"
     "0d5c25e50168306377aedbe9089fd2463ded88b83211cf51b73b150608cc7a60"
     "0d0f11b9a742948482e1b109d8faf15b450aa7322e892fa2208c6691e3fecf4c"
     "711191b14d75a72147",
     "9dcebbd3281ea3dd8e9a1ef7d55a97abd6743e56ebc0c190cb2c4e14160b385e"
     "0bf508dddf754bd02c7c208447c131ce23e47a4a14dfaf5dd8bc601323950f75"
     "4e05d46e9232f83fc5120fbbef6f5347a826ec79a93820718d4ec7a2b7cfaaa4"
     "4b21e16d726448b62f803811aff4f6d827ed78e738ce8a507b81a8ae13131192"
     "8039213de18a5120dc9b7370baca878f50ff254418de3da50c"},
    {"3bd2093fcbcb0d034d8c569583c5425c1a53171ea299f8cc3bbf9ae3530adfce",
     60000U,
     "",
     "8349b7a2690b63d01204800c288ff1138a1d473c832c90ea8b3fc102d0bb3adc"
     "44261b247c7c3d6760bfbe979d061c305f46d94c0582ac3099f0bf249f8cb234",
     "30a6757ff8439b975363f166a0fa0e36722ab35936abd704297948f45083f4d4"
     "99433137ce931f7fca28a0acd3bc30f57b550acbc21cbd45bbef0739d9caf30c"
     "14b94829deb27f0b1923a2af704ae5d6"},
};

/** One line of bip324_packets.txt; see the comment at its top. */
struct Bip324Packet {
    uint32_t index{0};
    Bytes length_key;
    Bytes packet_key;
    bool ignore{false};
    Bytes contents;
    uint32_t multiply{0};
    Bytes aad;
    bool whole{false};
    Bytes ciphertext;
};

std::vector<Bip324Packet> LoadBip324Packets()
{
    const std::string_view text{reinterpret_cast<const char*>(test::data::bip324_packets.data()),
                                test::data::bip324_packets.size()};
    std::vector<Bip324Packet> packets;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        const std::string_view line = text.substr(pos, end - pos);
        pos = end + 1;
        if (line.empty() || line.front() == '#') continue;

        std::vector<std::string_view> tokens;
        for (size_t start = 0; start < line.size();) {
            size_t space = line.find(' ', start);
            if (space == std::string_view::npos) space = line.size();
            tokens.push_back(line.substr(start, space - start));
            start = space + 1;
        }
        if (tokens.size() != 10 || tokens[0] != "packet") std::abort();
        const auto bytes = [](std::string_view token) { return token == "-" ? Bytes{} : Hex(token); };
        const auto number = [](std::string_view token) {
            uint32_t value = 0;
            if (std::from_chars(token.data(), token.data() + token.size(), value).ec != std::errc{}) std::abort();
            return value;
        };
        Bip324Packet p;
        p.index = number(tokens[1]);
        p.length_key = bytes(tokens[2]);
        p.packet_key = bytes(tokens[3]);
        p.ignore = tokens[4] == "1";
        p.contents = bytes(tokens[5]);
        p.multiply = number(tokens[6]);
        p.aad = bytes(tokens[7]);
        p.whole = tokens[8] == "all";
        p.ciphertext = bytes(tokens[9]);
        packets.push_back(std::move(p));
    }
    return packets;
}

struct Case {
    Bytes key;
    Bytes nonce;
    Bytes aad;
    Bytes plain;
    Bytes cipher;
};

} // namespace

FLOW_TEST(chacha20poly1305, reference_matches_vectors)
{
    for (const AeadVector& v : AEAD_VECTORS) {
        const Bytes key = Hex(v.key), nonce = Hex(v.nonce), aad = Hex(v.aad), plain = Hex(v.plain);
        FLOW_CHECK_EQUAL(HexStr(test::ref::AeadEncrypt(Fixed<32>(key), Fixed<12>(nonce), aad, plain)),
                         std::string{v.cipher});
    }
}

FLOW_TEST(chacha20poly1305, vectors)
{
    // As in Bitcoin Core: the plaintext whole, then nine times in two parts
    // split at random; and the keystream.
    test::ForEachChaCha20Poly1305Backend([] {
        TestRng rng("FlowCoin ChaCha20Poly1305 test: vector splits");
        for (const AeadVector& v : AEAD_VECTORS) {
            const Bytes key = Hex(v.key), nonce = Hex(v.nonce), aad = Hex(v.aad), plain = Hex(v.plain);
            const Bytes expected = Hex(v.cipher);
            ChaCha20Poly1305 aead{Fixed<32>(key)};
            for (int i = 0; i < 10; ++i) {
                const size_t split = i == 0 ? plain.size() : rng.Below(plain.size() + 1);
                Bytes cipher(plain.size() + ChaCha20Poly1305::EXPANSION);
                if (i == 0) {
                    aead.Encrypt(plain, aad, Fixed<12>(nonce), cipher);
                } else {
                    aead.Encrypt(std::span{plain}.first(split), std::span{plain}.subspan(split), aad, Fixed<12>(nonce),
                                 cipher);
                }
                FLOW_CHECK(cipher == expected);

                Bytes decrypted(plain.size());
                const bool ok = i == 0 ? aead.Decrypt(cipher, aad, Fixed<12>(nonce), decrypted)
                                       : aead.Decrypt(cipher, aad, Fixed<12>(nonce), std::span{decrypted}.first(split),
                                                      std::span{decrypted}.subspan(split));
                FLOW_CHECK(ok);
                FLOW_CHECK(decrypted == plain);
            }
            Bytes keystream(plain.size());
            aead.Keystream(Fixed<12>(nonce), keystream);
            for (size_t i = 0; i < plain.size(); ++i) FLOW_CHECK_EQUAL(plain[i] ^ keystream[i], int{expected[i]});
        }
    });
}

FLOW_TEST(chacha20poly1305, matches_reference)
{
    // Random keys, nonces and data; plaintexts of every length to 300 bytes
    // and around the 4096-byte pieces Encrypt and Decrypt work in, split in
    // two at random, also in place.
    TestRng rng("FlowCoin ChaCha20Poly1305 test: reference");
    std::vector<size_t> lengths;
    for (size_t len = 0; len <= 300; ++len) lengths.push_back(len);
    for (const size_t len : {4095, 4096, 4097, 8191, 8192, 8193, 12289, 65543}) lengths.push_back(len);
    std::vector<Case> cases;
    for (const size_t len : lengths) {
        const size_t aad_len = len % 7 == 0 ? rng.Below(100) : rng.Below(20);
        Case c{rng.Next(32), rng.Next(12), rng.Next(aad_len), rng.Next(len), {}};
        c.cipher = test::ref::AeadEncrypt(Fixed<32>(c.key), Fixed<12>(c.nonce), c.aad, c.plain);
        cases.push_back(std::move(c));
    }
    test::ForEachChaCha20Poly1305Backend([&] {
        TestRng splits("FlowCoin ChaCha20Poly1305 test: reference splits");
        for (const Case& c : cases) {
            const size_t len = c.plain.size();
            ChaCha20Poly1305 aead{Fixed<32>(c.key)};
            const size_t split1 = splits.Below(len + 1), split2 = splits.Below(len + 1);
            Bytes cipher(len + 16);
            const std::span<const uint8_t> plain{c.plain};
            aead.Encrypt(plain.first(split1), plain.subspan(split1), c.aad, Fixed<12>(c.nonce), cipher);
            FLOW_CHECK(cipher == c.cipher);
            Bytes decrypted(len);
            FLOW_CHECK(aead.Decrypt(c.cipher, c.aad, Fixed<12>(c.nonce), std::span{decrypted}.first(split2),
                                    std::span{decrypted}.subspan(split2)));
            FLOW_CHECK(decrypted == c.plain);

            // In place: each part of the plaintext where it goes in the ciphertext.
            Bytes buffer = c.plain;
            buffer.resize(len + 16);
            const std::span<uint8_t> text = std::span{buffer}.first(len);
            aead.Encrypt(text.first(split1), text.subspan(split1), c.aad, Fixed<12>(c.nonce), buffer);
            FLOW_CHECK(buffer == c.cipher);
            FLOW_CHECK(aead.Decrypt(buffer, c.aad, Fixed<12>(c.nonce), text.first(split2), text.subspan(split2)));
            FLOW_CHECK(std::equal(text.begin(), text.end(), c.plain.begin()));
        }
    });
}

FLOW_TEST(chacha20poly1305, rejects_forgeries)
{
    // A changed bit anywhere in the ciphertext or the tag, other associated
    // data, another nonce or key: Decrypt fails, and the plaintext buffers,
    // in place the ciphertext too, are zeroed.
    test::ForEachChaCha20Poly1305Backend([] {
        TestRng rng("FlowCoin ChaCha20Poly1305 test: forgeries");
        for (const size_t len : {0, 1, 16, 33, 300, 5000}) {
            const Bytes key = rng.Next(32), other_key = rng.Next(32), nonce = rng.Next(12);
            const Bytes aad = rng.Next(13), plain = rng.Next(len);
            ChaCha20Poly1305 aead{Fixed<32>(key)};
            Bytes cipher(len + 16);
            aead.Encrypt(plain, aad, Fixed<12>(nonce), cipher);

            const auto rejected = [&](ChaCha20Poly1305& with, const Bytes& c, const Bytes& a, const Bytes& n) {
                Bytes out(len, 0x5a);
                const size_t split = len / 3;
                const bool ok = with.Decrypt(c, a, Fixed<12>(n), std::span{out}.first(split),
                                             std::span{out}.subspan(split));
                return !ok && AllZero(out);
            };
            // Every bit of a short ciphertext; 400 at random in a long one.
            const size_t bits = 8 * cipher.size();
            for (size_t k = 0; k < std::min<size_t>(bits, 400); ++k) {
                const size_t bit = bits <= 400 ? k : rng.Below(bits);
                Bytes forged = cipher;
                forged[bit / 8] ^= static_cast<uint8_t>(1 << (bit % 8));
                FLOW_CHECK(rejected(aead, forged, aad, nonce));
            }
            Bytes other_aad = aad;
            other_aad[12] ^= 1;
            FLOW_CHECK(rejected(aead, cipher, other_aad, nonce));
            // One zero byte more: the padded data is the same, the length is not.
            other_aad = aad;
            other_aad.push_back(0);
            FLOW_CHECK(rejected(aead, cipher, other_aad, nonce));
            FLOW_CHECK(rejected(aead, cipher, Bytes{}, nonce));
            for (size_t i = 0; i < 12; ++i) {
                Bytes other_nonce = nonce;
                other_nonce[i] ^= 0x80;
                FLOW_CHECK(rejected(aead, cipher, aad, other_nonce));
            }
            ChaCha20Poly1305 other{Fixed<32>(other_key)};
            FLOW_CHECK(rejected(other, cipher, aad, nonce));

            // The genuine ciphertext still decrypts, also in place.
            Bytes buffer = cipher;
            FLOW_CHECK(aead.Decrypt(buffer, aad, Fixed<12>(nonce), std::span{buffer}.first(len)));
            FLOW_CHECK(std::equal(plain.begin(), plain.end(), buffer.begin()));
            // A forgery in place leaves zeros where the ciphertext was.
            buffer = cipher;
            buffer[len] ^= 1;
            FLOW_CHECK(!aead.Decrypt(buffer, aad, Fixed<12>(nonce), std::span{buffer}.first(len)));
            FLOW_CHECK(AllZero(std::span{buffer}.first(len)));
        }
    });
}

FLOW_TEST(fschacha20poly1305, vectors)
{
    // As in Bitcoin Core: packet packets first, then this one, whole or in
    // two parts; packets that fail to decrypt count as well.
    test::ForEachChaCha20Poly1305Backend([] {
        TestRng rng("FlowCoin FSChaCha20Poly1305 test: vector splits");
        for (const FSAeadVector& v : FSAEAD_VECTORS) {
            const Bytes key = Hex(v.key), aad = Hex(v.aad), plain = Hex(v.plain), expected = Hex(v.cipher);
            for (int i = 0; i < 4; ++i) {
                const size_t split = i == 0 ? plain.size() : rng.Below(plain.size() + 1);
                std::array<uint8_t, FSChaCha20Poly1305::EXPANSION> dummy{};

                FSChaCha20Poly1305 sender{Fixed<32>(key), 224};
                for (uint64_t k = 0; k < v.packet; ++k) sender.Encrypt({}, {}, dummy);
                Bytes cipher(plain.size() + FSChaCha20Poly1305::EXPANSION);
                if (i == 0) {
                    sender.Encrypt(plain, aad, cipher);
                } else {
                    sender.Encrypt(std::span{plain}.first(split), std::span{plain}.subspan(split), aad, cipher);
                }
                FLOW_CHECK(cipher == expected);

                FSChaCha20Poly1305 receiver{Fixed<32>(key), 224};
                const std::array<uint8_t, FSChaCha20Poly1305::EXPANSION> forged{};
                for (uint64_t k = 0; k < v.packet; ++k) FLOW_CHECK(!receiver.Decrypt(forged, {}, std::span<uint8_t>{}));
                Bytes decrypted(plain.size());
                const bool ok = i == 0 ? receiver.Decrypt(cipher, aad, decrypted)
                                       : receiver.Decrypt(cipher, aad, std::span{decrypted}.first(split),
                                                          std::span{decrypted}.subspan(split));
                FLOW_CHECK(ok);
                FLOW_CHECK(decrypted == plain);
            }
        }
    });
}

FLOW_TEST(fschacha20poly1305, matches_reference)
{
    // Packet i is sealed under the nonce LE32(i mod interval) || LE64(i /
    // interval); after every interval packets the key becomes the first 32
    // bytes of the encryption of zeros under the nonce LE32(0xffffffff) ||
    // LE64(rekeyings so far). Every fifth packet arrives forged: it is
    // rejected but counts.
    test::ForEachChaCha20Poly1305Backend([] {
        TestRng rng("FlowCoin FSChaCha20Poly1305 test: reference");
        for (const uint32_t interval : {1U, 3U, 224U}) {
            Bytes key = rng.Next(32);
            FSChaCha20Poly1305 sender{Fixed<32>(key), interval}, receiver{Fixed<32>(key), interval};
            for (uint64_t i = 0; i < 3 * uint64_t{interval} + 2; ++i) {
                const ChaCha20Nonce nonce = MakeChaCha20Nonce(static_cast<uint32_t>(i % interval), i / interval);
                const Bytes aad = rng.Next(rng.Below(20)), plain = rng.Next(rng.Below(100));
                Bytes cipher(plain.size() + 16);
                sender.Encrypt(plain, aad, cipher);
                FLOW_CHECK(cipher == test::ref::AeadEncrypt(Fixed<32>(key), nonce, aad, plain));

                Bytes decrypted(plain.size());
                if (i % 5 == 4) {
                    cipher.back() ^= 1;
                    FLOW_CHECK(!receiver.Decrypt(cipher, aad, decrypted));
                } else {
                    FLOW_CHECK(receiver.Decrypt(cipher, aad, decrypted));
                    FLOW_CHECK(decrypted == plain);
                }
                if ((i + 1) % interval == 0) {
                    const Bytes zeros(32, 0);
                    key = test::ref::ChaCha20Encrypt(Fixed<32>(key), MakeChaCha20Nonce(0xffffffff, i / interval), 1,
                                                     zeros);
                }
            }
        }
    });
}

FLOW_TEST(bip324, packet_vectors)
{
    // The packet layer of BIP 324: the length of the contents under
    // FSChaCha20, then a header byte and the contents under
    // FSChaCha20Poly1305, both rekeyed every 224 packets. The contents of
    // the packets before do not matter, only their number. The receiving
    // side gets the packet back.
    const std::vector<Bip324Packet> packets = LoadBip324Packets();
    FLOW_CHECK_EQUAL(packets.size(), size_t{7});
    test::ForEachChaCha20Poly1305Backend([&] {
        for (const Bip324Packet& v : packets) {
            Bytes contents;
            for (uint32_t i = 0; i < v.multiply; ++i) {
                contents.insert(contents.end(), v.contents.begin(), v.contents.end());
            }
            const uint8_t length[3]{static_cast<uint8_t>(contents.size()), static_cast<uint8_t>(contents.size() >> 8),
                                    static_cast<uint8_t>(contents.size() >> 16)};
            const uint8_t header[1]{static_cast<uint8_t>(v.ignore ? 0x80 : 0)};

            FSChaCha20 send_length{Fixed<32>(v.length_key), 224};
            FSChaCha20Poly1305 send_packet{Fixed<32>(v.packet_key), 224};
            for (uint32_t i = 0; i < v.index; ++i) {
                uint8_t dummy_length[3]{}, dummy[1 + 16];
                send_length.Crypt(dummy_length, dummy_length);
                send_packet.Encrypt(std::span<const uint8_t>{header}, {}, dummy);
            }
            Bytes out(3 + 1 + contents.size() + 16);
            send_length.Crypt(length, std::span{out}.first(3));
            send_packet.Encrypt(header, contents, v.aad, std::span{out}.subspan(3));
            if (v.whole) {
                FLOW_CHECK(out == v.ciphertext);
            } else {
                FLOW_CHECK(out.size() >= v.ciphertext.size());
                FLOW_CHECK(std::equal(v.ciphertext.begin(), v.ciphertext.end(), out.end() - v.ciphertext.size()));
            }

            FSChaCha20 recv_length{Fixed<32>(v.length_key), 224};
            FSChaCha20Poly1305 recv_packet{Fixed<32>(v.packet_key), 224};
            for (uint32_t i = 0; i < v.index; ++i) {
                uint8_t dummy_length[3]{}, dummy[1]{};
                const uint8_t forged[1 + 16]{};
                recv_length.Crypt(dummy_length, dummy_length);
                FLOW_CHECK(!recv_packet.Decrypt(forged, {}, dummy));
            }
            uint8_t decrypted_length[3];
            recv_length.Crypt(std::span{out}.first(3), decrypted_length);
            FLOW_CHECK(std::equal(length, length + 3, decrypted_length));
            uint8_t decrypted_header[1];
            Bytes decrypted(contents.size());
            FLOW_CHECK(recv_packet.Decrypt(std::span{out}.subspan(3), v.aad, decrypted_header, decrypted));
            FLOW_CHECK(decrypted_header[0] == header[0]);
            FLOW_CHECK(decrypted == contents);
        }
    });
}
