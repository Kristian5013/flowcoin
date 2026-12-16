// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// AutoFile tests (streams.h), after Bitcoin Core's xor_file: the masking of
// a file by position, against a byte-by-byte reference, through writes,
// reads, skips and seeks; a stream whose position cannot be known; and the
// failures of a null file, a read past the end and a write to a file opened
// for reading.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>
#include <test/util/tempdir.h>

#include <streams.h>
#include <util/obfuscation.h>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <ios>
#include <span>

#include <fcntl.h>
#include <unistd.h>

using namespace flow;
using namespace flow::test;

namespace {

/** data XORed with key by stream position, data starting at offset. */
Bytes MaskedAt(Bytes data, const Bytes& key, size_t offset = 0)
{
    for (size_t i = 0; i < data.size(); ++i) data[i] ^= key[(offset + i) % key.size()];
    return data;
}

Bytes FileBytes(const std::filesystem::path& path)
{
    Bytes bytes(std::filesystem::file_size(path));
    std::FILE* file = std::fopen(path.c_str(), "rb");
    const size_t got = file ? std::fread(bytes.data(), 1, bytes.size(), file) : 0;
    if (file) std::fclose(file);
    bytes.resize(got);
    return bytes;
}

Bytes Slice(const Bytes& bytes, size_t begin, size_t size)
{
    return Bytes(bytes.begin() + static_cast<std::ptrdiff_t>(begin),
                 bytes.begin() + static_cast<std::ptrdiff_t>(begin + size));
}

} // namespace

FLOW_TEST(streams, autofile_null)
{
    AutoFile file{nullptr};
    FLOW_CHECK(file.IsNull());
    uint8_t byte{0};
    FLOW_CHECK_THROWS(file.read(std::span{&byte, 1}), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.write(std::span<const uint8_t>{&byte, 1}), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.ignore(1), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.seek(0, SEEK_SET), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.tell(), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.Commit(), std::ios_base::failure);
    FLOW_CHECK_THROWS(file.Truncate(0), std::ios_base::failure);
    FLOW_CHECK_EQUAL(file.fclose(), 0);
}

FLOW_TEST(streams, autofile_masked_by_position)
{
    // Two pieces, the second longer than the buffer a masked write goes
    // through and starting off a multiple of 8, lie on disk as the reference
    // masks the whole stream, and read back plain whole, from a position the
    // file was opened at, after a skip and after seeks of every origin.
    const TempDir dir{"autofile_masked"};
    const std::filesystem::path path = std::filesystem::path{dir.Path()} / "masked.dat";
    TestRng rng{"autofile"};
    const Bytes key = rng.Next(8);
    const Obfuscation obfuscation{std::span<const uint8_t, 8>{key.data(), 8}};
    const Bytes first = rng.Next(13), second = rng.Next(200'000);
    const Bytes stream = Concat({first, second});
    {
        AutoFile file{std::fopen(path.c_str(), "wb"), obfuscation};
        FLOW_CHECK_EQUAL(file.tell(), 0);
        file.write(first);
        file.write(second);
        FLOW_CHECK_EQUAL(file.tell(), static_cast<int64_t>(stream.size()));
        FLOW_CHECK_EQUAL(file.fclose(), 0);
        FLOW_CHECK(file.IsNull());
    }
    FLOW_CHECK(FileBytes(path) == MaskedAt(stream, key));
    {
        AutoFile file{std::fopen(path.c_str(), "rb"), obfuscation};
        Bytes back(stream.size());
        file.read(back);
        FLOW_CHECK(back == stream);
        uint8_t byte{0};
        FLOW_CHECK_THROWS(file.read(std::span{&byte, 1}), std::ios_base::failure);
        FLOW_CHECK_THROWS(file.ignore(1), std::ios_base::failure);
    }
    {
        std::FILE* raw = std::fopen(path.c_str(), "rb");
        FLOW_CHECK(raw && fseeko(raw, 1001, SEEK_SET) == 0);
        AutoFile file{raw, obfuscation};
        FLOW_CHECK_EQUAL(file.tell(), 1001);
        Bytes piece(500);
        file.read(piece);
        FLOW_CHECK(piece == Slice(stream, 1001, 500));
        file.ignore(5003);
        FLOW_CHECK_EQUAL(file.tell(), 6504);
        file.read(piece);
        FLOW_CHECK(piece == Slice(stream, 6504, 500));
        file.seek(-7, SEEK_END);
        FLOW_CHECK_EQUAL(file.tell(), static_cast<int64_t>(stream.size() - 7));
        Bytes tail(7);
        file.read(tail);
        FLOW_CHECK(tail == Slice(stream, stream.size() - 7, 7));
        file.seek(5, SEEK_SET);
        file.read(tail);
        FLOW_CHECK(tail == Slice(stream, 5, 7));
        file.seek(-3, SEEK_CUR);
        FLOW_CHECK_EQUAL(file.tell(), 9);
        file.read(tail);
        FLOW_CHECK(tail == Slice(stream, 9, 7));
    }
    // A write at a position masks for that position, and without the key the
    // file reads as it lies.
    {
        std::FILE* raw = std::fopen(path.c_str(), "rb+");
        FLOW_CHECK(raw && fseeko(raw, 77, SEEK_SET) == 0);
        AutoFile file{raw, obfuscation};
        file.write(Bytes(10, 0xaa));
        FLOW_CHECK_EQUAL(file.fclose(), 0);
    }
    Bytes changed = stream;
    for (size_t i = 77; i < 87; ++i) changed[i] = 0xaa;
    {
        AutoFile file{std::fopen(path.c_str(), "rb")};
        Bytes back(stream.size());
        file.read(back);
        FLOW_CHECK(back == MaskedAt(changed, key));
    }
}

FLOW_TEST(streams, autofile_unknown_position)
{
    // A pipe has no position: with a key nothing is read or written, since
    // the mask would be guessed; without one the bytes pass as they are. The
    // reading end does not block and the writing end is closed before a
    // read, so that a read cannot hang the test in place of failing.
    const Bytes key = Hex("0102030405060708");
    const Obfuscation key_obfuscation{std::span<const uint8_t, 8>{key.data(), 8}};
    for (const bool masked : {true, false}) {
        const Obfuscation obfuscation = masked ? key_obfuscation : Obfuscation{};
        int fds[2];
        FLOW_CHECK_EQUAL(pipe(fds), 0);
        FLOW_CHECK_EQUAL(fcntl(fds[0], F_SETFL, O_NONBLOCK), 0);
        AutoFile in{fdopen(fds[0], "rb"), obfuscation};
        AutoFile out{fdopen(fds[1], "wb"), obfuscation};
        FLOW_CHECK_THROWS(out.tell(), std::ios_base::failure);
        Bytes back(3);
        if (masked) {
            FLOW_CHECK_THROWS(out.write(Hex("c0ffee")), std::ios_base::failure);
            FLOW_CHECK_EQUAL(out.fclose(), 0);
            FLOW_CHECK_THROWS(in.read(back), std::ios_base::failure);
        } else {
            out.write(Hex("c0ffee"));
            FLOW_CHECK_EQUAL(out.fclose(), 0);
            in.read(back);
            FLOW_CHECK(back == Hex("c0ffee"));
        }
    }
}

FLOW_TEST(streams, autofile_commit_truncate_and_write_errors)
{
    const TempDir dir{"autofile_truncate"};
    const std::filesystem::path path = std::filesystem::path{dir.Path()} / "file.dat";
    {
        AutoFile file{std::fopen(path.c_str(), "wb")};
        file.write(Bytes(100, 7));
        FLOW_CHECK(file.Commit());
        FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 100u);
        // What stdio still holds is written out before the cut, not after.
        file.write(Bytes(50, 8));
        FLOW_CHECK_EQUAL(file.tell(), 150);
        FLOW_CHECK(file.Truncate(120));
        FLOW_CHECK_EQUAL(file.fclose(), 0);
    }
    FLOW_CHECK(FileBytes(path) == Concat({Bytes(100, 7), Bytes(20, 8)}));
    // Opened for reading, a file takes no write.
    AutoFile file{std::fopen(path.c_str(), "rb")};
    FLOW_CHECK_THROWS(file.write(Bytes(1, 0)), std::ios_base::failure);
}
