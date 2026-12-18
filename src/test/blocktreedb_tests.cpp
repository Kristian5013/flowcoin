// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Block index database tests (node/blockstorage.h): its records byte for
// byte, unmasked, what reading them back refuses, and the block index loaded
// back as written.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/rawdb.h>
#include <test/util/tempdir.h>

#include <chain.h>
#include <dbwrapper.h>
#include <kernel/chainparams.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <primitives/block.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::node;
using namespace flow::test;

namespace {

std::string Chars(const Bytes& bytes) { return std::string(bytes.begin(), bytes.end()); }

/** The database's options, masking asked for: the block index database
 *  must not mask all the same. */
DBWrapper::Options MaskingAskedFor()
{
    DBWrapper::Options options;
    options.obfuscate = true;
    return options;
}

/** Block indexes kept under their hashes, as a node keeps them. */
class IndexMap
{
public:
    /** The block kept under hash, made if need be; null for the null hash. */
    BlockIndex* Insert(const uint256& hash)
    {
        if (hash.IsNull()) return nullptr;
        auto [it, inserted] = m_blocks.try_emplace(hash);
        if (inserted) it->second.phash_block = &it->first;
        return &it->second;
    }

    const BlockIndex* Find(const uint256& hash) const
    {
        const auto it = m_blocks.find(hash);
        return it == m_blocks.end() ? nullptr : &it->second;
    }

    size_t size() const noexcept { return m_blocks.size(); }

    void Load(const BlockTreeDB& db, const ChainParams& params) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        db.LoadBlockIndexGuts(params.GetConsensus(), [this](const uint256& hash) { return Insert(hash); });
    }

private:
    std::map<uint256, BlockIndex> m_blocks;
};

/** Regtest's genesis header and count - 1 more, each on the one before,
 *  mined to meet regtest's target. */
std::vector<BlockHeader> MinedHeaders(const ChainParams& params, size_t count)
{
    std::vector<BlockHeader> headers{params.GenesisBlock().header};
    while (headers.size() < count) {
        BlockHeader header;
        header.version = 1;
        header.prev_hash = headers.back().GetHash();
        header.merkle_root = HashFrom(static_cast<uint8_t>(headers.size()));
        header.time = headers.back().time + 600;
        header.bits = headers.back().bits;
        while (!CheckProofOfWork(header.GetHash(), header.bits, params.GetConsensus())) ++header.nonce;
        headers.push_back(header);
    }
    return headers;
}

/** Whether f throws DBError for the reason given. */
template <typename F>
bool FailsFor(F&& f, std::string_view reason)
{
    try {
        f();
    } catch (const DBError& e) {
        return std::string_view{e.what()}.find(reason) != std::string_view::npos;
    }
    return false;
}

} // namespace

FLOW_TEST(blocktreedb, file_records)
{
    // What each file holds under 'f' and its number as 4 bytes, each field a
    // varint, and the last block file under 'l' as 4 bytes; not masked,
    // though the options ask for it.
    const TempDir dir{"blocktreedb_files"};
    const BlockFileInfo first{.blocks = 3, .size = 1000, .undo_size = 200, .height_first = 10, .height_last = 300,
                              .time_first = 1781913600, .time_last = 1781999999};
    const BlockFileInfo third{.blocks = 1, .size = 8, .undo_size = 0, .height_first = 7, .height_last = 7,
                              .time_first = 1, .time_last = 1};
    {
        BlockTreeDB db{dir.Path(), MaskingAskedFor()};
        FLOW_CHECK(!db.ReadLastBlockFile().has_value());
        FLOW_CHECK(!db.ReadBlockFileInfo(0).has_value());
        const std::vector<std::pair<int, const BlockFileInfo*>> files{{0, &first}, {2, &third}};
        db.WriteBatchSync(files, 2, {});
        FLOW_CHECK(db.ReadBlockFileInfo(0) == first);
        FLOW_CHECK(!db.ReadBlockFileInfo(1).has_value());
        FLOW_CHECK(db.ReadBlockFileInfo(2) == third);
        FLOW_CHECK(db.ReadLastBlockFile() == 2);
        FLOW_CHECK_THROWS(db.WriteBatchSync({}, -1, {}), std::logic_error);
        FLOW_CHECK(db.ReadLastBlockFile() == 2);
    }
    const std::map<std::string, std::string> expected{
        {Chars(Hex("6600000000")), Chars(Hex("03" "8668" "8048" "0a" "812c" "85d0d6af00" "85d0dbd17f"))},
        {Chars(Hex("6602000000")), Chars(Hex("01" "08" "00" "07" "07" "01" "01"))},
        {"l", Chars(Hex("02000000"))},
    };
    FLOW_CHECK(RawRecords(dir.Path()) == expected);

    // A record that does not parse, or a negative last file, fails the read.
    RawWrite(dir.Path(), Chars(Hex("6600000000")),
             Chars(Hex("03" "8668" "8048" "0a" "812c" "85d0d6af00" "85d0dbd17f" "00")));
    RawWrite(dir.Path(), Chars(Hex("6601000000")), Chars(Hex("03" "86")));
    RawWrite(dir.Path(), "l", Chars(Hex("ffffffff")));
    BlockTreeDB db{dir.Path(), {}};
    FLOW_CHECK(FailsFor([&] { db.ReadBlockFileInfo(0); }, "the info of block file 0 does not parse"));
    FLOW_CHECK(FailsFor([&] { db.ReadBlockFileInfo(1); }, "the info of block file 1 does not parse"));
    FLOW_CHECK(db.ReadBlockFileInfo(2) == third);
    FLOW_CHECK(FailsFor([&] { db.ReadLastBlockFile(); }, "negative"));
    db.WriteBatchSync({}, 0, {});
    FLOW_CHECK(db.ReadLastBlockFile() == 0);
}

FLOW_TEST(blocktreedb, flags)
{
    // The reindex flag is '1' under 'R' while a reindex is under way and no
    // record after; a named flag is '1' or '0' under 'F' and the name.
    const TempDir dir{"blocktreedb_flags"};
    const std::string pruned = std::string{"F\x10"} + "prunedblockfiles";
    {
        BlockTreeDB db{dir.Path(), MaskingAskedFor()};
        FLOW_CHECK(!db.IsReindexing());
        db.WriteReindexing(true);
        FLOW_CHECK(db.IsReindexing());
        FLOW_CHECK(!db.ReadFlag("prunedblockfiles").has_value());
        db.WriteFlag("prunedblockfiles", true);
        FLOW_CHECK(db.ReadFlag("prunedblockfiles") == true);
        FLOW_CHECK(!db.ReadFlag("prunedblockfile").has_value());
    }
    FLOW_CHECK(RawRecords(dir.Path()) == (std::map<std::string, std::string>{{"R", "1"}, {pruned, "1"}}));
    {
        BlockTreeDB db{dir.Path(), {}};
        db.WriteReindexing(false);
        FLOW_CHECK(!db.IsReindexing());
        db.WriteFlag("prunedblockfiles", false);
        FLOW_CHECK(db.ReadFlag("prunedblockfiles") == false);
    }
    FLOW_CHECK(RawRecords(dir.Path()) == (std::map<std::string, std::string>{{pruned, "0"}}));

    // Any other value fails the read.
    RawWrite(dir.Path(), "R", "0");
    RawWrite(dir.Path(), pruned, "2");
    BlockTreeDB db{dir.Path(), {}};
    FLOW_CHECK(FailsFor([&] { db.IsReindexing(); }, "the reindex flag is not '1'"));
    FLOW_CHECK(FailsFor([&] { db.ReadFlag("prunedblockfiles"); }, "the flag prunedblockfiles is neither"));
}

FLOW_TEST(blocktreedb, load_block_index)
{
    LOCK(cs_main);
    // Three blocks written in one batch, with what a file holds and the
    // flags, come back field by field, linked to their parents; the records
    // around the blocks' are not taken for blocks.
    const auto params = ChainParams::RegTest();
    const std::vector<BlockHeader> headers = MinedHeaders(*params, 3);
    IndexMap written;
    std::vector<BlockIndex*> blocks;
    for (size_t height = 0; height < headers.size(); ++height) {
        BlockIndex& block = *written.Insert(headers[height].GetHash());
        const uint256* hash = block.phash_block;
        block = BlockIndex{headers[height]};
        block.phash_block = hash;
        block.pprev = written.Insert(headers[height].prev_hash);
        block.height = static_cast<int>(height);
        blocks.push_back(&block);
    }
    blocks[0]->status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO;
    blocks[0]->data_pos = 8;
    blocks[0]->undo_pos = 8;
    blocks[0]->tx_count = 1;
    blocks[1]->status = BLOCK_VALID_TREE | BLOCK_HAVE_DATA;
    blocks[1]->file = 1;
    blocks[1]->data_pos = 70000;
    blocks[2]->status = BLOCK_VALID_TRANSACTIONS | BLOCK_FAILED_VALID;
    blocks[2]->tx_count = 3;
    const std::vector<const BlockIndex*> to_write(blocks.begin(), blocks.end());
    const BlockFileInfo info{.blocks = 1, .size = 300, .undo_size = 100, .height_first = 0, .height_last = 0,
                             .time_first = headers[0].time, .time_last = headers[0].time};
    const std::vector<std::pair<int, const BlockFileInfo*>> files{{0, &info}, {1, &info}};

    auto written_db = [&](const TempDir& dir) {
        BlockTreeDB db{dir.Path(), {}};
        db.WriteReindexing(true);
        db.WriteFlag("prunedblockfiles", false);
        db.WriteBatchSync(files, 1, to_write);
    };
    const TempDir dir{"blocktreedb_load"};
    written_db(dir);
    IndexMap loaded;
    loaded.Load(BlockTreeDB{dir.Path(), {}}, *params);
    FLOW_CHECK_EQUAL(loaded.size(), headers.size());
    for (const BlockIndex* block : blocks) {
        const BlockIndex* got = loaded.Find(block->GetBlockHash());
        FLOW_CHECK(got != nullptr && *got->phash_block == block->GetBlockHash());
        if (got == nullptr) continue;
        FLOW_CHECK(got->pprev == (block->pprev == nullptr ? nullptr : loaded.Find(block->pprev->GetBlockHash())));
        FLOW_CHECK_EQUAL(got->height, block->height);
        FLOW_CHECK_EQUAL(got->status, block->status);
        FLOW_CHECK_EQUAL(got->file, block->file);
        FLOW_CHECK_EQUAL(got->data_pos, block->data_pos);
        FLOW_CHECK_EQUAL(got->undo_pos, block->undo_pos);
        FLOW_CHECK_EQUAL(got->tx_count, block->tx_count);
        FLOW_CHECK(Ser(got->GetBlockHeader()) == Ser(block->GetBlockHeader()));
    }
    FLOW_CHECK(loaded.Find(headers[2].GetHash())->pprev == loaded.Find(headers[1].GetHash()));
    FLOW_CHECK(loaded.Find(headers[0].GetHash())->pprev == nullptr);

    // A record under another block's hash, with a status Bitcoin Core does
    // not give, failing its proof of work, or that does not parse, fails the
    // load, as a key that does not parse does.
    // The load's error, or none.
    auto load_with = [&](const Bytes& key, const Bytes& value) -> std::optional<std::string> {
        LOCK(cs_main);
        const TempDir other{"blocktreedb_other"};
        written_db(other);
        RawWrite(other.Path(), Chars(key), Chars(value));
        IndexMap index;
        try {
            index.Load(BlockTreeDB{other.Path(), {}}, *params);
        } catch (const DBError& e) {
            return e.what();
        }
        return std::nullopt;
    };
    auto load_fails_with = [&](const Bytes& key, const Bytes& value, std::string_view reason) {
        const std::optional<std::string> error = load_with(key, value);
        return error.has_value() && error->find(reason) != std::string::npos;
    };
    auto key_of = [](const uint256& hash) { return Concat({Hex("62"), Bytes(hash.begin(), hash.end())}); };
    const Bytes key1 = key_of(headers[1].GetHash());
    FLOW_CHECK(load_fails_with(key1, Ser(DiskBlockIndex{*blocks[2]}), "holds another block"));
    for (const uint32_t status : {uint32_t{BLOCK_VALID_TREE | 128}, uint32_t{6}, uint32_t{7}, uint32_t{256}}) {
        DiskBlockIndex unknown{*blocks[1]};
        unknown.status = status;
        FLOW_CHECK(load_fails_with(key1, Ser(unknown), "has an unknown status"));
    }
    DiskBlockIndex known{*blocks[1]};
    known.status = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_MASK | BLOCK_FAILED_VALID | BLOCK_FAILED_CHILD;
    FLOW_CHECK(load_with(key1, Ser(known)) == std::nullopt);

    BlockHeader unmined = headers[1];
    unmined.bits = 0x1d00ffff;
    FLOW_CHECK(!CheckProofOfWork(unmined.GetHash(), unmined.bits, params->GetConsensus()));
    DiskBlockIndex weak{*blocks[1]};
    weak.bits = unmined.bits;
    FLOW_CHECK(load_fails_with(key_of(unmined.GetHash()), Ser(weak), "fails its proof of work"));

    FLOW_CHECK(load_fails_with(key1, Concat({Ser(DiskBlockIndex{*blocks[1]}), Hex("00")}),
                               "the block " + headers[1].GetHash().ToHex() + " does not parse"));
    FLOW_CHECK(load_fails_with(Concat({key1, Hex("00")}), Ser(DiskBlockIndex{*blocks[1]}), "key does not parse"));
    FLOW_CHECK(load_fails_with(Bytes(key1.begin(), key1.end() - 1), Ser(DiskBlockIndex{*blocks[1]}),
                               "key does not parse"));
}
