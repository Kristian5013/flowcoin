// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Flat file tests (flatfile.h), after Bitcoin Core's flatfile_tests: the
// names of the files, opening them to write and to read at a position,
// masking their data by position, and growing them in chunks, cutting them
// back and committing them.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>
#include <test/util/tempdir.h>

#include <flatfile.h>
#include <streams.h>
#include <util/fs_helpers.h>
#include <util/obfuscation.h>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <ios>
#include <limits>
#include <span>
#include <stdexcept>

using namespace flow;
using namespace flow::test;

namespace {

Bytes FileBytes(const std::filesystem::path& path)
{
    Bytes bytes(std::filesystem::file_size(path));
    std::FILE* file = std::fopen(path.c_str(), "rb");
    const size_t got = file ? std::fread(bytes.data(), 1, bytes.size(), file) : 0;
    if (file) std::fclose(file);
    bytes.resize(got);
    return bytes;
}

} // namespace

FLOW_TEST(flatfile, file_names)
{
    const FlatFileSeq seq{"/data/blocks", "blk", 100};
    FLOW_CHECK(seq.FileName({0, 0}) == std::filesystem::path{"/data/blocks/blk00000.dat"});
    FLOW_CHECK(seq.FileName({42, 1000}) == std::filesystem::path{"/data/blocks/blk00042.dat"});
    FLOW_CHECK(seq.FileName({99999, 0}) == std::filesystem::path{"/data/blocks/blk99999.dat"});
    FLOW_CHECK(seq.FileName({123456, 0}) == std::filesystem::path{"/data/blocks/blk123456.dat"});
    FLOW_CHECK_THROWS((FlatFileSeq{"/data/blocks", "blk", 0}), std::invalid_argument);
}

FLOW_TEST(flatfile, open)
{
    // Two pieces written each at its position read back in one go and from
    // the second's position. A file opened read-only is never created, nor
    // written to, and a file of the sequence that holds nothing reads
    // nothing.
    const TempDir dir{"flatfile_open"};
    const std::filesystem::path blocks = std::filesystem::path{dir.Path()} / "blocks";
    const FlatFileSeq seq{blocks, "a", 16 * 1024};
    const Bytes first = Bytes(300, 0x11), second = Bytes(200, 0x22);
    FLOW_CHECK(seq.Open({0, 0}, /*read_only=*/true).IsNull());
    FLOW_CHECK(!std::filesystem::exists(blocks));
    FLOW_CHECK(seq.Open(FlatFilePos{}).IsNull());
    {
        AutoFile file = seq.Open({0, 0});
        FLOW_CHECK(!file.IsNull());
        file.write(first);
        FLOW_CHECK_EQUAL(file.fclose(), 0);
    }
    {
        AutoFile file = seq.Open({0, 300}, /*read_only=*/true);
        FLOW_CHECK_THROWS(file.write(second), std::ios_base::failure);
    }
    {
        AutoFile file = seq.Open({0, 300});
        FLOW_CHECK_EQUAL(file.tell(), 300);
        file.write(second);
        FLOW_CHECK_EQUAL(file.fclose(), 0);
    }
    {
        AutoFile file = seq.Open({0, 0}, /*read_only=*/true);
        Bytes back(500);
        file.read(back);
        FLOW_CHECK(back == Concat({first, second}));
    }
    {
        AutoFile file = seq.Open({0, 300}, /*read_only=*/true);
        Bytes back(200);
        file.read(back);
        FLOW_CHECK(back == second);
    }
    {
        AutoFile file = seq.Open({1, 300});
        FLOW_CHECK(!file.IsNull());
        uint8_t byte{0};
        FLOW_CHECK_THROWS(file.read(std::span{&byte, 1}), std::ios_base::failure);
    }
}

FLOW_TEST(flatfile, masked)
{
    // With a key, data written at a position lies on disk masked for that
    // position and reads back plain through the sequence; a sequence without
    // the key reads it as it lies.
    const TempDir dir{"flatfile_masked"};
    TestRng rng{"flatfile"};
    const Bytes key = rng.Next(8);
    const FlatFileSeq seq{dir.Path(), "blk", 1024, Obfuscation{std::span<const uint8_t, 8>{key.data(), 8}}};
    const FlatFileSeq plain{dir.Path(), "blk", 1024};
    const Bytes data = rng.Next(1000);
    {
        AutoFile file = seq.Open({3, 21});
        file.write(data);
        FLOW_CHECK_EQUAL(file.fclose(), 0);
    }
    const Bytes on_disk = FileBytes(seq.FileName({3, 0}));
    FLOW_CHECK_EQUAL(on_disk.size(), 1021u);
    Bytes expected = Concat({Bytes(21, 0), data});
    for (size_t i = 21; i < expected.size(); ++i) expected[i] ^= key[i % 8];
    FLOW_CHECK(on_disk == expected);
    Bytes back(1000);
    seq.Open({3, 21}, /*read_only=*/true).read(back);
    FLOW_CHECK(back == data);
    plain.Open({3, 21}, /*read_only=*/true).read(back);
    FLOW_CHECK(back == Bytes(expected.begin() + 21, expected.end()));
}

FLOW_TEST(flatfile, allocate)
{
    // As in Bitcoin Core: a file grows to whole chunks when the bytes to add
    // do not fit in the chunks it has. More than the disk holds allocates
    // nothing.
    const TempDir dir{"flatfile_allocate"};
    const FlatFileSeq seq{dir.Path(), "a", 100};
    const std::filesystem::path path = seq.FileName({0, 0});
    bool out_of_space{true};
    FLOW_CHECK_EQUAL(seq.Allocate({0, 0}, 1, out_of_space), 100u);
    FLOW_CHECK(!out_of_space);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 100u);
    FLOW_CHECK(FileBytes(path) == Bytes(100, 0));
    FLOW_CHECK_EQUAL(seq.Allocate({0, 99}, 1, out_of_space), 0u);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 100u);
    FLOW_CHECK_EQUAL(seq.Allocate({0, 99}, 2, out_of_space), 101u);
    FLOW_CHECK(!out_of_space);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 200u);
    FLOW_CHECK_EQUAL(seq.Allocate({0, 200}, size_t{1} << 62, out_of_space), 0u);
    FLOW_CHECK(out_of_space);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 200u);
}

FLOW_TEST(flatfile, disk_space)
{
    // 50 MiB stay free for everything else. The free space moves while other
    // tests run, so the bounds keep 25 MiB from it on either side.
    const TempDir dir{"flatfile_space"};
    const uint64_t available = std::filesystem::space(dir.Path()).available;
    constexpr uint64_t MiB{1u << 20};
    FLOW_CHECK(available > 100 * MiB);
    if (available <= 100 * MiB) return;
    FLOW_CHECK(CheckDiskSpace(dir.Path()));
    FLOW_CHECK(CheckDiskSpace(dir.Path(), available - 75 * MiB));
    FLOW_CHECK(!CheckDiskSpace(dir.Path(), available - 25 * MiB));
    FLOW_CHECK(!CheckDiskSpace(dir.Path(), std::numeric_limits<uint64_t>::max()));
    FLOW_CHECK_THROWS(CheckDiskSpace(std::filesystem::path{dir.Path()} / "missing"), std::filesystem::filesystem_error);
}

FLOW_TEST(flatfile, flush)
{
    // As in Bitcoin Core: a flush commits the file as it is, and a finalizing
    // one first cuts it back to the position given.
    const TempDir dir{"flatfile_flush"};
    const FlatFileSeq seq{dir.Path(), "a", 100};
    const std::filesystem::path path = seq.FileName({0, 0});
    bool out_of_space{false};
    seq.Allocate({0, 0}, 1, out_of_space);
    FLOW_CHECK(seq.Flush({0, 1}));
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 100u);
    FLOW_CHECK(seq.Flush({0, 1}, /*finalize=*/true));
    FLOW_CHECK_EQUAL(std::filesystem::file_size(path), 1u);
}
