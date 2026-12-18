// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block file tests (node/blockstorage.h), after Bitcoin Core's
// blockmanager_tests: the key in xor.dat, the block and undo records byte for
// byte, what reading them back refuses, the move to the next file with the
// undo files keeping up and lagging behind, and flushing.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/tempdir.h>

#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <undo.h>
#include <util/obfuscation.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace flow;
using namespace flow::node;
using namespace flow::test;

namespace {

using Path = std::filesystem::path;

Bytes FileBytes(const Path& path)
{
    Bytes bytes(std::filesystem::file_size(path));
    std::FILE* file = std::fopen(path.c_str(), "rb");
    const size_t got = file ? std::fread(bytes.data(), 1, bytes.size(), file) : 0;
    if (file) std::fclose(file);
    bytes.resize(got);
    return bytes;
}

void WriteFile(const Path& path, const Bytes& bytes)
{
    std::FILE* file = std::fopen(path.c_str(), "wb");
    if (!file) return;
    std::fwrite(bytes.data(), 1, bytes.size(), file);
    std::fclose(file);
}

/** XOR the bytes of the file at offset with delta, as rot would change them:
 *  on a masked file, the plain bytes change by the same delta. */
void Flip(const Path& path, size_t offset, const Bytes& delta)
{
    std::FILE* file = std::fopen(path.c_str(), "rb+");
    if (!file) return;
    Bytes bytes(delta.size());
    if (fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0 &&
        std::fread(bytes.data(), 1, bytes.size(), file) == bytes.size()) {
        for (size_t i = 0; i < delta.size(); ++i) bytes[i] ^= delta[i];
        if (fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0) std::fwrite(bytes.data(), 1, bytes.size(), file);
    }
    std::fclose(file);
}

/** data XORed with key by its position in the file, from 0. */
Bytes Masked(Bytes data, std::span<const uint8_t> key)
{
    for (size_t i = 0; i < data.size(); ++i) data[i] ^= key[i % key.size()];
    return data;
}

Bytes Prefix(const Bytes& bytes, size_t size)
{
    return Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(size));
}

/** A regtest block of a coinbase and extra copies of the transaction
 *  transaction_tests spells out, mined to meet regtest's target. */
Block MakeBlock(const ChainParams& params, uint64_t time, size_t extra = 0)
{
    Block block = CreateGenesisBlock(time, 0, params.GenesisBlock().header.bits);
    for (size_t i = 0; i < extra; ++i) block.transactions.push_back(MakeTransactionRef(KnownTransaction()));
    block.header.merkle_root = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.header.GetHash(), block.header.bits, params.GetConsensus())) ++block.header.nonce;
    return block;
}

BlockUndo MakeUndo(uint8_t seed, size_t coins)
{
    BlockUndo undo;
    TxUndo& tx = undo.txundo.emplace_back();
    for (size_t i = 0; i < coins; ++i) {
        const Amount amount = static_cast<Amount>(seed + i) * COIN;
        tx.prevouts.push_back(Coin{TxOut{amount, Program{0, Run(seed, 32)}}, static_cast<uint32_t>(100 + i), i == 0});
    }
    return undo;
}

Bytes MessageStart(const ChainParams& params)
{
    return Bytes(params.MessageStart().begin(), params.MessageStart().end());
}

Bytes Key(const BlockManager& manager)
{
    return Bytes(manager.GetObfuscation().Key().begin(), manager.GetObfuscation().Key().end());
}

/** Whether f throws BlockFileError for the reason given, so that a check
 *  that is gone does not hide behind another that fails later. */
template <typename F>
bool FailsFor(F&& f, std::string_view reason)
{
    try {
        f();
    } catch (const BlockFileError& e) {
        return std::string_view{e.what()}.find(reason) != std::string_view::npos;
    }
    return false;
}

/** The delta that turns the plain length from into to. */
Bytes LengthDelta(uint32_t from, uint32_t to)
{
    Bytes delta = Ser(from);
    const Bytes target = Ser(to);
    for (size_t i = 0; i < delta.size(); ++i) delta[i] ^= target[i];
    return delta;
}

} // namespace

FLOW_TEST(blockstorage, xor_key)
{
    // A new blocks directory gets a random key in xor.dat, which a restart
    // reads back, or without use_xor the key of zeros, which a restart with
    // it keeps. A key that masks cannot be turned off, a key file must be 8
    // bytes, and a directory that holds anything but hidden files, such as a
    // lock, and no key file is refused.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_xor"};
    const Path blocks = Path{dir.Path()} / "blocks";
    Bytes key;
    {
        const BlockManager manager{*params, {.blocks_dir = blocks}};
        FLOW_CHECK(static_cast<bool>(manager.GetObfuscation()));
        key = Key(manager);
        FLOW_CHECK(FileBytes(blocks / "xor.dat") == key);
    }
    FLOW_CHECK(Key(BlockManager{*params, {.blocks_dir = blocks}}) == key);
    FLOW_CHECK(FailsFor([&] { BlockManager{*params, {.blocks_dir = blocks, .use_xor = false}}; },
                        "cannot be turned off"));

    const Path plain = Path{dir.Path()} / "plain";
    FLOW_CHECK(!BlockManager(*params, {.blocks_dir = plain, .use_xor = false}).GetObfuscation());
    FLOW_CHECK(FileBytes(plain / "xor.dat") == Bytes(8, 0));
    FLOW_CHECK(!BlockManager(*params, {.blocks_dir = plain}).GetObfuscation());

    const Path locked = Path{dir.Path()} / "locked";
    std::filesystem::create_directories(locked);
    WriteFile(locked / ".lock", {});
    FLOW_CHECK(static_cast<bool>(BlockManager(*params, {.blocks_dir = locked}).GetObfuscation()));

    const Path orphan_file = Path{dir.Path()} / "orphan_file";
    std::filesystem::create_directories(orphan_file);
    WriteFile(orphan_file / "blk00000.dat", Bytes(100, 1));
    FLOW_CHECK(FailsFor([&] { BlockManager{*params, {.blocks_dir = orphan_file}}; }, "no xor.dat"));
    FLOW_CHECK(!std::filesystem::exists(orphan_file / "xor.dat"));
    const Path orphan_dir = Path{dir.Path()} / "orphan_dir";
    std::filesystem::create_directories(orphan_dir / ".index");
    FLOW_CHECK(FailsFor([&] { BlockManager{*params, {.blocks_dir = orphan_dir}}; }, "no xor.dat"));

    for (const size_t size : {7u, 9u}) {
        const Path bad = Path{dir.Path()} / ("bad" + std::to_string(size));
        std::filesystem::create_directories(bad);
        WriteFile(bad / "xor.dat", Bytes(size, 5));
        FLOW_CHECK(FailsFor([&] { BlockManager{*params, {.blocks_dir = bad}}; }, "is not 8 bytes"));
    }
}

FLOW_TEST(blockstorage, file_info)
{
    // Blocks arrive out of order: the first and last heights and times are
    // the least and greatest.
    BlockFileInfo info;
    info.AddBlock(5, 5000);
    info.AddBlock(3, 3000);
    info.AddBlock(7, 4000);
    FLOW_CHECK_EQUAL(info.blocks, 3u);
    FLOW_CHECK_EQUAL(info.height_first, 3u);
    FLOW_CHECK_EQUAL(info.height_last, 7u);
    FLOW_CHECK_EQUAL(info.time_first, 3000u);
    FLOW_CHECK_EQUAL(info.time_last, 5000u);
}

FLOW_TEST(blockstorage, block_records)
{
    LOCK(cs_main);
    // Each block is the chain's message start, its length as 4 bytes and the
    // block, the file masked by position; the position given back is the
    // block's, after its header. The file grows in 16 MiB chunks.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_blocks"};
    BlockManager manager{*params, {.blocks_dir = dir.Path()}};
    const Block& genesis = params->GenesisBlock();
    const Block block = MakeBlock(*params, genesis.header.time + 600, 2);
    const Bytes first = Ser(genesis), second = Ser(block);
    const FlatFilePos pos0 = manager.WriteBlock(genesis, 0);
    const FlatFilePos pos1 = manager.WriteBlock(block, 1);
    FLOW_CHECK(pos0 == (FlatFilePos{0, 8}));
    FLOW_CHECK(pos1 == (FlatFilePos{0, static_cast<uint32_t>(8 + first.size() + 8)}));

    FLOW_CHECK(Ser(manager.ReadBlock(pos0, genesis.header.GetHash())) == first);
    FLOW_CHECK(Ser(manager.ReadBlock(pos1)) == second);
    FLOW_CHECK(manager.ReadRawBlock(pos1) == second);

    const Bytes records = Concat({MessageStart(*params), Ser(uint32_t(first.size())), first, MessageStart(*params),
                                  Ser(uint32_t(second.size())), second});
    const Bytes on_disk = FileBytes(Path{dir.Path()} / "blk00000.dat");
    FLOW_CHECK_EQUAL(on_disk.size(), size_t{16} << 20);
    FLOW_CHECK(Prefix(on_disk, records.size()) == Masked(records, Key(manager)));
    FLOW_CHECK(Bytes(on_disk.begin() + static_cast<std::ptrdiff_t>(records.size()), on_disk.end()) ==
               Bytes(on_disk.size() - records.size(), 0));

    const BlockFileInfo* info = manager.GetBlockFileInfo(0);
    FLOW_CHECK(info != nullptr && manager.GetBlockFileInfo(1) == nullptr && manager.MaxBlockfileNum() == 0);
    if (!info) return;
    FLOW_CHECK_EQUAL(info->blocks, 2u);
    FLOW_CHECK_EQUAL(info->size, records.size());
    FLOW_CHECK_EQUAL(info->undo_size, 0u);
    FLOW_CHECK_EQUAL(info->height_first, 0u);
    FLOW_CHECK_EQUAL(info->height_last, 1u);
    FLOW_CHECK_EQUAL(info->time_first, genesis.header.time);
    FLOW_CHECK_EQUAL(info->time_last, genesis.header.time + 600);
}

FLOW_TEST(blockstorage, read_buffer_reused_across_sizes)
{
    LOCK(cs_main);
    // ReadBlock reads into one buffer the manager keeps and reuses, so a big
    // block, then a small one, then a big one again must each come back whole:
    // the buffer shrinks to the small record and grows back, with nothing of
    // the previous block left in front of the next.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_buffer_reuse"};
    BlockManager manager{*params, {.blocks_dir = dir.Path()}};
    const Block small = MakeBlock(*params, 1000, 0);
    const Block big = MakeBlock(*params, 2000, 40);
    FLOW_CHECK(Ser(small).size() < Ser(big).size());
    const FlatFilePos small_pos = manager.WriteBlock(small, 1);
    const FlatFilePos big_pos = manager.WriteBlock(big, 2);
    FLOW_CHECK(Ser(manager.ReadBlock(big_pos)) == Ser(big));
    FLOW_CHECK(Ser(manager.ReadBlock(small_pos)) == Ser(small));
    FLOW_CHECK(Ser(manager.ReadBlock(big_pos)) == Ser(big));
    FLOW_CHECK(Ser(manager.ReadBlock(small_pos)) == Ser(small));
}

FLOW_TEST(blockstorage, read_block_from_many_threads)
{
    LOCK(cs_main);
    // ReadBlock takes the manager's spare buffer from its slot under a small
    // mutex, reads and parses without the lock, and puts the buffer back if
    // it is the larger, so any thread may read a block. A second reader that
    // finds the slot empty allocates its own buffer, as Bitcoin Core's does.
    // Without the slot the buffer would be shared and two reads would mix one
    // block's bytes onto another's; here several threads read blocks of
    // different sizes at once, each checking it comes back whole.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_threads"};
    BlockManager manager{*params, {.blocks_dir = dir.Path()}};
    std::vector<FlatFilePos> positions;
    std::vector<std::vector<uint8_t>> serialized;
    int height = 0;
    for (size_t extra : {0uz, 3uz, 12uz, 40uz}) {
        const Block block = MakeBlock(*params, 1000 + extra, extra);
        positions.push_back(manager.WriteBlock(block, height));
        serialized.push_back(Ser(block));
        ++height;
    }
    std::atomic<int> wrong{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&] {
            for (int round = 0; round < 40; ++round) {
                for (size_t i = 0; i < positions.size(); ++i) {
                    try {
                        if (Ser(manager.ReadBlock(positions[i])) != serialized[i]) {
                            wrong.fetch_add(1);
                        }
                    } catch (const BlockFileError&) {
                        wrong.fetch_add(1); // a mixed buffer did not parse
                    }
                }
            }
        });
    }
    for (std::thread& thread : threads) thread.join();
    FLOW_CHECK_EQUAL(wrong.load(), 0);
}

FLOW_TEST(blockstorage, block_read_failures)
{
    LOCK(cs_main);
    // A read fails rather than give back what is not the block written
    // there: no record can start before position 8 or in a file that is not
    // there, and a record must carry the chain's message start, a length
    // that stays within the largest block and its file, checked before
    // anything is allocated for it, and is the block's to the byte, a header
    // that meets its target, and the hash asked for.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_read"};
    // One manager at a time holds a blocks directory.
    std::optional<BlockManager> owned{std::in_place, *params, BlockManager::Options{.blocks_dir = dir.Path()}};
    BlockManager& manager = *owned;
    const Block& genesis = params->GenesisBlock();
    const FlatFilePos pos = manager.WriteBlock(genesis, 0);
    const uint32_t size = static_cast<uint32_t>(Ser(genesis).size());
    const Path file = Path{dir.Path()} / "blk00000.dat";
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(FlatFilePos{0, 7}); }, "no record"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(FlatFilePos{}); }, "no record"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(FlatFilePos{5, 8}); }, "cannot open"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(pos, HashFrom(1)); }, "not the one expected"));
    Flip(file, 3, Hex("01"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(pos); }, "message start"));
    Flip(file, 3, Hex("01"));

    // 16 MiB more runs past the file, which is one 16 MiB chunk; more than
    // the largest block, in a file grown sparse to 200 MB, fails all the same.
    const Bytes past_file = LengthDelta(size, size + (16u << 20));
    Flip(file, 4, past_file);
    FLOW_CHECK(FailsFor([&] { manager.ReadRawBlock(pos); }, "runs past its file"));
    Flip(file, 4, past_file);
    std::filesystem::resize_file(file, 200'000'000);
    const Bytes too_large = LengthDelta(size, 129'000'000);
    Flip(file, 4, too_large);
    FLOW_CHECK(FailsFor([&] { manager.ReadRawBlock(pos); }, "runs past its file"));
    Flip(file, 4, too_large);
    const Bytes longer = LengthDelta(size, size + 1);
    Flip(file, 4, longer);
    FLOW_CHECK_EQUAL(manager.ReadRawBlock(pos).size(), size_t{size} + 1);
    FLOW_CHECK(FailsFor([&] { manager.ReadBlock(pos); }, "does not parse"));
    Flip(file, 4, longer);
    FLOW_CHECK(Ser(manager.ReadBlock(pos)) == Ser(genesis));
    owned.reset();
    const auto main = ChainParams::Main();
    FLOW_CHECK(FailsFor([&] { BlockManager(*main, {.blocks_dir = dir.Path()}).ReadBlock(pos); }, "message start"));

    // The main chain's genesis block meets a real target, which one changed
    // bit of its nonce misses.
    const TempDir main_dir{"blockstorage_read_main"};
    BlockManager main_manager{*main, {.blocks_dir = main_dir.Path()}};
    const FlatFilePos main_pos = main_manager.WriteBlock(main->GenesisBlock(), 0);
    FLOW_CHECK(Ser(main_manager.ReadBlock(main_pos)) == Ser(main->GenesisBlock()));
    Flip(Path{main_dir.Path()} / "blk00000.dat", 8 + 80, Hex("01"));
    FLOW_CHECK(FailsFor([&] { main_manager.ReadBlock(main_pos); }, "proof of work"));
}

FLOW_TEST(blockstorage, undo_records)
{
    LOCK(cs_main);
    // Undo data goes to the undo file of its block's file: the message
    // start, the length, the data and cSHAKE256(S = "FLC/undo") of the
    // parent's hash and the data. It reads back only for that parent and
    // as it was written.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_undo"};
    std::optional<BlockManager> owned{std::in_place, *params, BlockManager::Options{.blocks_dir = dir.Path()}};
    BlockManager& manager = *owned;
    manager.WriteBlock(params->GenesisBlock(), 0);
    const BlockUndo undo = MakeUndo(3, 4), other = MakeUndo(9, 1);
    const uint256 parent = HashFrom(7);
    const FlatFilePos pos = manager.WriteBlockUndo(undo, parent, 0, 1);
    const FlatFilePos pos2 = manager.WriteBlockUndo(other, HashFrom(8), 0, 2);
    const Bytes data = Ser(undo), data2 = Ser(other);
    FLOW_CHECK(pos == (FlatFilePos{0, 8}));
    FLOW_CHECK(pos2 == (FlatFilePos{0, static_cast<uint32_t>(8 + data.size() + 32 + 8)}));
    FLOW_CHECK(manager.ReadBlockUndo(pos, parent) == undo);
    FLOW_CHECK(manager.ReadBlockUndo(pos2, HashFrom(8)) == other);
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(pos, HashFrom(8)); }, "checksum"));

    const uint256 checksum = CShake("FLC/undo", Concat({Bytes(parent.begin(), parent.end()), data}));
    const Bytes record =
        Concat({MessageStart(*params), Ser(uint32_t(data.size())), data, Bytes(checksum.begin(), checksum.end())});
    const Path file = Path{dir.Path()} / "rev00000.dat";
    const Bytes on_disk = FileBytes(file);
    FLOW_CHECK_EQUAL(on_disk.size(), size_t{1} << 20);
    FLOW_CHECK(Prefix(on_disk, record.size()) == Masked(record, Key(manager)));
    const BlockFileInfo* info = manager.GetBlockFileInfo(0);
    FLOW_CHECK(info && info->undo_size == record.size() + 8 + data2.size() + 32);

    Flip(file, 8 + 3, Hex("10"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(pos, parent); }, "checksum"));
    Flip(file, 8 + 3, Hex("10"));
    Flip(file, 8 + data.size() + 31, Hex("01"));
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(pos, parent); }, "checksum"));
    Flip(file, 8 + data.size() + 31, Hex("01"));
    const uint32_t length = static_cast<uint32_t>(data.size());
    const Bytes past_file = LengthDelta(length, length + (1u << 24));
    Flip(file, 4, past_file);
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(pos, parent); }, "runs past its file"));
    Flip(file, 4, past_file);
    FLOW_CHECK(manager.ReadBlockUndo(pos, parent) == undo);
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(FlatFilePos{0, 4}, parent); }, "no record"));
    // A record whose checksum holds over bytes that are no undo data,
    // written in after the others, masked for its place in the file.
    const Bytes junk = Hex("05ffffffff");
    const uint256 junk_checksum = CShake("FLC/undo", Concat({Bytes(parent.begin(), parent.end()), junk}));
    const Bytes junk_record =
        Concat({MessageStart(*params), Ser(uint32_t(junk.size())), junk,
                Bytes(junk_checksum.begin(), junk_checksum.end())});
    const size_t at = info ? info->undo_size : 0;
    Bytes delta(junk_record.size());
    const Bytes key = Key(manager);
    for (size_t i = 0; i < delta.size(); ++i) delta[i] = static_cast<uint8_t>(junk_record[i] ^ key[(at + i) % 8]);
    Flip(file, at, delta);
    FLOW_CHECK(FailsFor([&] { manager.ReadBlockUndo(FlatFilePos{0, static_cast<uint32_t>(at + 8)}, parent); },
                        "does not parse"));
    FLOW_CHECK_THROWS(manager.WriteBlockUndo(undo, parent, 1, 3), std::logic_error);
    owned.reset();
    const auto main = ChainParams::Main();
    FLOW_CHECK(FailsFor([&] { BlockManager(*main, {.blocks_dir = dir.Path()}).ReadBlockUndo(pos, parent); },
                        "message start"));
}

FLOW_TEST(blockstorage, next_file)
{
    LOCK(cs_main);
    // With files of at most 1,000 bytes, a block that would reach the limit
    // goes to the next file, and the file left behind is cut back to its
    // data, its undo file too when the undo data has kept up with the
    // blocks. A block larger than a file gets a file of its own.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_next"};
    BlockManager manager{*params, {.blocks_dir = dir.Path(), .max_blockfile_size = 1000}};
    const auto blk = [&](int n) { return Path{dir.Path()} / std::format("blk{:05}.dat", n); };
    const auto rev = [&](int n) { return Path{dir.Path()} / std::format("rev{:05}.dat", n); };
    std::vector<Block> blocks;
    for (int height = 0; height < 6; ++height) blocks.push_back(MakeBlock(*params, 1000 + height, 0));
    const uint32_t record = static_cast<uint32_t>(Ser(blocks[0]).size()) + 8;
    const uint32_t per_file = 999 / record;
    FLOW_CHECK(per_file >= 2 && per_file < 6);
    for (int height = 0; height < 6; ++height) {
        const FlatFilePos pos = manager.WriteBlock(blocks[static_cast<size_t>(height)], height);
        const uint32_t index = static_cast<uint32_t>(height) % per_file;
        FLOW_CHECK(pos == (FlatFilePos{height / static_cast<int>(per_file), index * record + 8}));
        manager.WriteBlockUndo(MakeUndo(static_cast<uint8_t>(height), 1), HashFrom(1), pos.file, height);
    }
    const BlockFileInfo* info0 = manager.GetBlockFileInfo(0);
    FLOW_CHECK(info0 && info0->blocks == per_file && info0->height_last == per_file - 1);
    const int current = manager.MaxBlockfileNum();
    FLOW_CHECK_EQUAL(current, 5 / static_cast<int>(per_file));
    for (int n = 0; n < current; ++n) {
        const BlockFileInfo* info = manager.GetBlockFileInfo(n);
        if (!info) continue;
        FLOW_CHECK_EQUAL(std::filesystem::file_size(blk(n)), info->size);
        FLOW_CHECK_EQUAL(std::filesystem::file_size(rev(n)), info->undo_size);
    }
    FLOW_CHECK_EQUAL(std::filesystem::file_size(blk(current)), BLOCKFILE_CHUNK_SIZE);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(rev(current)), UNDOFILE_CHUNK_SIZE);
    FLOW_CHECK(Ser(manager.ReadBlock(FlatFilePos{1, 8})) == Ser(blocks[per_file]));

    const int last = manager.MaxBlockfileNum();
    const Block big = MakeBlock(*params, 2000, 3);
    FLOW_CHECK(Ser(big).size() > 1000);
    FLOW_CHECK(manager.WriteBlock(big, 6) == (FlatFilePos{last + 1, 8}));
    FLOW_CHECK(manager.WriteBlock(blocks[0], 7) == (FlatFilePos{last + 2, 8}));
    FLOW_CHECK(Ser(manager.ReadBlock(FlatFilePos{last + 1, 8})) == Ser(big));
}

FLOW_TEST(blockstorage, file_limit)
{
    LOCK(cs_main);
    // A file stays below its limit, as in Bitcoin Core: with room for
    // exactly three records it takes two.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_limit"};
    std::vector<Block> blocks;
    for (int height = 0; height < 3; ++height) blocks.push_back(MakeBlock(*params, 1000 + height, 0));
    const uint32_t record = static_cast<uint32_t>(Ser(blocks[0]).size()) + 8;
    BlockManager manager{*params, {.blocks_dir = dir.Path(), .max_blockfile_size = 3 * record}};
    FLOW_CHECK(manager.WriteBlock(blocks[0], 0) == (FlatFilePos{0, 8}));
    FLOW_CHECK(manager.WriteBlock(blocks[1], 1) == (FlatFilePos{0, record + 8}));
    FLOW_CHECK(manager.WriteBlock(blocks[2], 2) == (FlatFilePos{1, 8}));
}

FLOW_TEST(blockstorage, lagging_undo)
{
    LOCK(cs_main);
    // Blocks arrive ahead of their connection, so the undo files lag: a block
    // file left behind is cut back at once, its undo file once the undo data
    // of its last block is in.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_lag"};
    BlockManager manager{*params, {.blocks_dir = dir.Path(), .max_blockfile_size = 1000}};
    const Path blk0 = Path{dir.Path()} / "blk00000.dat";
    const Path rev0 = Path{dir.Path()} / "rev00000.dat";
    std::vector<FlatFilePos> positions;
    for (int height = 0; height < 6; ++height) {
        positions.push_back(manager.WriteBlock(MakeBlock(*params, 1000 + height, 0), height));
    }
    const BlockFileInfo* info0 = manager.GetBlockFileInfo(0);
    FLOW_CHECK(info0 && positions.back().file > 0);
    if (!info0) return;
    FLOW_CHECK_EQUAL(std::filesystem::file_size(blk0), info0->size);
    FLOW_CHECK(!std::filesystem::exists(rev0));
    for (int height = 0; height <= static_cast<int>(info0->height_last); ++height) {
        manager.WriteBlockUndo(MakeUndo(static_cast<uint8_t>(height), 2), HashFrom(1), 0, height);
        const bool last = height == static_cast<int>(info0->height_last);
        const uint64_t expected = last ? info0->undo_size : UNDOFILE_CHUNK_SIZE;
        FLOW_CHECK_EQUAL(std::filesystem::file_size(rev0), expected);
    }
}

FLOW_TEST(blockstorage, flush)
{
    LOCK(cs_main);
    // A flush commits the block file and its undo file as they are; a
    // finalizing one cuts them back to their data, the undo file only when
    // asked to. Before the first block there is nothing to flush.
    const auto params = ChainParams::RegTest();
    const TempDir dir{"blockstorage_flush"};
    BlockManager manager{*params, {.blocks_dir = dir.Path()}};
    FLOW_CHECK(manager.FlushBlockFile(0, /*finalize=*/true, /*finalize_undo=*/true));
    const FlatFilePos pos = manager.WriteBlock(params->GenesisBlock(), 0);
    manager.WriteBlockUndo(MakeUndo(1, 3), HashFrom(1), pos.file, 0);
    const Path blk = Path{dir.Path()} / "blk00000.dat";
    const Path rev = Path{dir.Path()} / "rev00000.dat";
    FLOW_CHECK(manager.FlushBlockFile(0, /*finalize=*/false, /*finalize_undo=*/false));
    FLOW_CHECK_EQUAL(std::filesystem::file_size(blk), BLOCKFILE_CHUNK_SIZE);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(rev), UNDOFILE_CHUNK_SIZE);
    FLOW_CHECK(manager.FlushBlockFile(0, /*finalize=*/true, /*finalize_undo=*/false));
    const BlockFileInfo* info = manager.GetBlockFileInfo(0);
    FLOW_CHECK(info != nullptr);
    if (!info) return;
    FLOW_CHECK_EQUAL(std::filesystem::file_size(blk), info->size);
    FLOW_CHECK_EQUAL(std::filesystem::file_size(rev), UNDOFILE_CHUNK_SIZE);
    FLOW_CHECK(manager.FlushBlockFile(0, /*finalize=*/true, /*finalize_undo=*/true));
    FLOW_CHECK_EQUAL(std::filesystem::file_size(rev), info->undo_size);
    FLOW_CHECK_THROWS(manager.FlushBlockFile(1, false, false), std::logic_error);
}
