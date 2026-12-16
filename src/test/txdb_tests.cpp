// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Coins database tests (txdb.h): the records on disk byte for byte; reading,
// writing and spending coins; a flush in pieces and the marks it leaves
// between them; a flush cut short, again and again, and then finished;
// records that do not parse; the cursor; the size estimate; and a cache over
// the database, reopened now and then, against a reference map.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>
#include <test/util/rawdb.h>
#include <test/util/tempdir.h>

#include <coins.h>
#include <consensus/amount.h>
#include <dbwrapper.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <txdb.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

constexpr uint8_t DIRTY{CoinsCacheEntry::DIRTY};

std::string Str(const Bytes& bytes) { return std::string{bytes.begin(), bytes.end()}; }

Coin RandomCoin(TestRng& rng)
{
    return Coin{TxOut{static_cast<Amount>(rng.Below(MAX_MONEY)), Program{0, rng.Next(32)}}, rng.Word() % 1'000'000,
                rng.Word() % 2 == 0};
}

OutPoint RandomOutPoint(TestRng& rng)
{
    const Bytes hash = rng.Next(32);
    return OutPoint{Txid::FromUint256(uint256{std::span<const uint8_t, 32>{hash}}), rng.Word() % 300};
}

/** Every coin the cursor visits. */
std::map<OutPoint, Coin> ReadAll(const CoinsViewDB& db)
{
    std::map<OutPoint, Coin> coins;
    for (CoinsViewDBCursor cursor = db.Cursor(); cursor.Valid(); cursor.Next()) {
        coins.emplace(cursor.Key(), cursor.Value());
    }
    return coins;
}

/** A map of entries to write: each coin of add, and a spend of each outpoint
 *  of spend, all DIRTY, as a cache passes them down. */
CoinsMap Changes(const std::map<OutPoint, Coin>& add, const std::vector<OutPoint>& spend)
{
    CoinsMap map{0, SaltedOutpointHasher{true}};
    for (const auto& [outpoint, coin] : add) map.emplace(outpoint, CoinsCacheEntry{coin, DIRTY});
    for (const OutPoint& outpoint : spend) map.emplace(outpoint, CoinsCacheEntry{Coin{}, DIRTY});
    return map;
}

/** Thrown from after_partial_write to cut a flush short. */
struct Crash {};

} // namespace

FLOW_TEST(txdb, records_on_disk)
{
    // As in Bitcoin Core: 'C', the txid and the index as a varint, holding
    // the coin; 'B' holding the best block; no 'H' after a flush; and the
    // obfuscation key, a random one, which masks every value but its own.
    const TempDir dir{"txdb_records"};
    const Txid txid = TxidFrom(0x10);
    const Coin coin{TxOut{50 * COIN, Program{0, Run(0x40, 32)}}, 200'000, true};
    const uint256 best = HashFrom(0x90);
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
        CoinsViewCache cache{&db, true};
        for (const uint32_t index : {0u, 0x7fu, 0x80u, 0x1234u}) cache.AddCoin(OutPoint{txid, index}, Coin{coin});
        cache.SetBestBlock(best);
        cache.Flush();
    }
    const std::map<std::string, std::string> expected = {
        {Str(Hex("42")), Str(Ser(best))},
        {Str(Concat({Hex("43"), Ser(txid), Hex("00")})), Str(Ser(coin))},
        {Str(Concat({Hex("43"), Ser(txid), Hex("7f")})), Str(Ser(coin))},
        {Str(Concat({Hex("43"), Ser(txid), Hex("8000")})), Str(Ser(coin))},
        {Str(Concat({Hex("43"), Ser(txid), Hex("a334")})), Str(Ser(coin))},
    };
    std::map<std::string, std::string> found = RawRecords(dir.Path());
    const auto key_record = found.extract(OBFUSCATION_KEY_RECORD);
    FLOW_CHECK(!key_record.empty() && key_record.mapped().size() == 9 && key_record.mapped()[0] == 8);
    if (key_record.empty() || key_record.mapped().size() != 9) return;
    std::array<uint8_t, 8> key;
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<uint8_t>(key_record.mapped()[1 + i]);
    FLOW_CHECK(std::ranges::any_of(key, [](uint8_t byte) { return byte != 0; }));
    std::map<std::string, std::string> unmasked;
    for (const auto& [record_key, value] : found) unmasked.emplace(record_key, Masked(value, key));
    FLOW_CHECK(unmasked == expected);
}

FLOW_TEST(txdb, read_write_and_spend)
{
    const TempDir dir{"txdb_read_write"};
    CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    // A new database has no best block and no flush under way.
    FLOW_CHECK(db.GetBestBlock().IsNull() && db.GetHeadBlocks().empty());
    const OutPoint a{TxidFrom(1), 0}, b{TxidFrom(1), 1}, absent{TxidFrom(2), 0};
    const Coin coin_a{TxOut{COIN, Program{0, Run(0x20, 32)}}, 5, false};
    const Coin coin_b{TxOut{2 * COIN, Program{1, Run(0x30, 32)}}, 6, true};
    CoinsMap map = Changes({{a, coin_a}, {b, coin_b}}, {});
    db.BatchWrite(map, HashFrom(0xA0), /*erase=*/true);
    FLOW_CHECK(map.empty());
    FLOW_CHECK(db.GetCoin(a) == coin_a && db.GetCoin(b) == coin_b && !db.GetCoin(absent));
    FLOW_CHECK(db.HaveCoin(a) && !db.HaveCoin(absent));
    FLOW_CHECK(db.GetBestBlock() == HashFrom(0xA0) && db.GetHeadBlocks().empty());
    // A spend erases the record; an entry that is not DIRTY is not written;
    // without erase the map keeps its entries.
    map = Changes({}, {a});
    map.emplace(absent, CoinsCacheEntry{coin_a, 0});
    db.BatchWrite(map, HashFrom(0xA1), /*erase=*/false);
    FLOW_CHECK_EQUAL(map.size(), 2u);
    FLOW_CHECK(!db.GetCoin(a) && db.GetCoin(b) == coin_b && !db.GetCoin(absent));
    FLOW_CHECK(db.GetBestBlock() == HashFrom(0xA1));
    // Through a cache: what it spends and adds reaches the database on Flush.
    CoinsViewCache cache{&db, true};
    FLOW_CHECK(cache.GetBestBlock() == HashFrom(0xA1));
    FLOW_CHECK(cache.SpendCoin(b));
    cache.AddCoin(absent, Coin{coin_a});
    cache.SetBestBlock(HashFrom(0xA2));
    FLOW_CHECK(db.GetCoin(b) == coin_b);
    cache.Flush();
    FLOW_CHECK(!db.GetCoin(b) && db.GetCoin(absent) == coin_a && db.GetBestBlock() == HashFrom(0xA2));
}

FLOW_TEST(txdb, flush_in_pieces)
{
    // With small batches a flush is many writes. Between them the database
    // has no best block and names the two blocks of the flush; after the
    // last, it is at the new block.
    const TempDir dir{"txdb_pieces"};
    TestRng rng{"txdb pieces"};
    const uint256 old_tip = HashFrom(0x01), new_tip = HashFrom(0x02);
    size_t partial = 0, marked = 0;
    CoinsViewDB* view = nullptr;
    CoinsViewDB::Options options{.batch_write_bytes = 4096, .after_partial_write = {}};
    options.after_partial_write = [&]() {
        ++partial;
        const std::vector<uint256> heads = view->GetHeadBlocks();
        if (view->GetBestBlock().IsNull() && heads.size() == 2 && heads[0] == new_tip && heads[1] == old_tip) ++marked;
    };
    CoinsViewDB db{dir.Path(), DBWrapper::Options{}, options};
    view = &db;
    CoinsMap empty{0, SaltedOutpointHasher{true}};
    db.BatchWrite(empty, old_tip, true);
    FLOW_CHECK_EQUAL(partial, 0u);
    std::map<OutPoint, Coin> coins;
    for (int i = 0; i < 2000; ++i) coins.emplace(RandomOutPoint(rng), RandomCoin(rng));
    CoinsMap map = Changes(coins, {});
    db.BatchWrite(map, new_tip, true);
    // About 80 bytes a coin: 2000 coins fill some 40 batches of 4 KiB.
    FLOW_CHECK(partial > 30 && partial < 50);
    FLOW_CHECK_EQUAL(marked, partial);
    FLOW_CHECK(db.GetBestBlock() == new_tip && db.GetHeadBlocks().empty());
    FLOW_CHECK(ReadAll(db) == coins);
}

FLOW_TEST(txdb, flush_cut_short)
{
    // A flush cut short leaves the two blocks named and the coins of both
    // mixed. It survives a reopen; only a flush to the same block may follow,
    // and it may be cut short too without losing the block it moves from.
    const TempDir dir{"txdb_cut_short"};
    TestRng rng{"txdb cut short"};
    const uint256 tip_a = HashFrom(0x0A), tip_b = HashFrom(0x0B);
    int crash_at = -1;
    CoinsViewDB::Options options{.batch_write_bytes = 2048, .after_partial_write = {}};
    options.after_partial_write = [&]() {
        if (crash_at-- == 0) throw Crash{};
    };
    std::map<OutPoint, Coin> at_a;
    for (int i = 0; i < 600; ++i) at_a.emplace(RandomOutPoint(rng), RandomCoin(rng));
    // Block B spends every third coin of A and creates 600 more.
    std::map<OutPoint, Coin> created;
    for (int i = 0; i < 600; ++i) created.emplace(RandomOutPoint(rng), RandomCoin(rng));
    std::vector<OutPoint> spent;
    std::map<OutPoint, Coin> at_b = created;
    size_t n = 0;
    for (const auto& [outpoint, coin] : at_a) {
        if (n++ % 3 == 0) {
            spent.push_back(outpoint);
        } else {
            at_b.emplace(outpoint, coin);
        }
    }
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, options};
        CoinsMap map = Changes(at_a, {});
        db.BatchWrite(map, tip_a, true);
        crash_at = 3;
        map = Changes(created, spent);
        bool crashed = false;
        try {
            db.BatchWrite(map, tip_b, true);
        } catch (const Crash&) {
            crashed = true;
        }
        FLOW_CHECK(crashed);
    }
    CoinsViewDB db{dir.Path(), DBWrapper::Options{}, options};
    const std::vector<uint256> heads{tip_b, tip_a};
    FLOW_CHECK(db.GetBestBlock().IsNull() && db.GetHeadBlocks() == heads);
    const std::map<OutPoint, Coin> mixed = ReadAll(db);
    FLOW_CHECK(mixed != at_a && mixed != at_b);
    // A flush to another block is refused and changes nothing.
    CoinsMap map = Changes(created, spent);
    FLOW_CHECK_THROWS(db.BatchWrite(map, HashFrom(0x0C), true), std::logic_error);
    FLOW_CHECK(db.GetHeadBlocks() == heads && ReadAll(db) == mixed);
    // Cut short again, the flush still moves from A.
    crash_at = 1;
    map = Changes(created, spent);
    FLOW_CHECK_THROWS(db.BatchWrite(map, tip_b, true), Crash);
    FLOW_CHECK(db.GetBestBlock().IsNull() && db.GetHeadBlocks() == heads);
    // Finished, the database is at B.
    crash_at = -1;
    map = Changes(created, spent);
    db.BatchWrite(map, tip_b, true);
    FLOW_CHECK(db.GetBestBlock() == tip_b && db.GetHeadBlocks().empty());
    FLOW_CHECK(ReadAll(db) == at_b);
}

FLOW_TEST(txdb, records_that_do_not_parse)
{
    // A record the database holds but that does not parse is a failure of
    // the database, not an absent coin or block.
    const TempDir dir{"txdb_bad_records"};
    const OutPoint junk{TxidFrom(1), 0}, trailing{TxidFrom(1), 1}, good{TxidFrom(1), 2};
    const Coin coin{TxOut{COIN, Program{0, Run(0x20, 32)}}, 5, false};
    const auto key = [](const OutPoint& outpoint) {
        return Str(Concat({Hex("43"), Ser(outpoint.txid), Ser(VARINT(outpoint.index))}));
    };
    // A database that holds data but no obfuscation key is no coins database.
    {
        const TempDir other{"txdb_no_key"};
        RawWrite(other.Path(), "B", Str(Ser(HashFrom(1))));
        FLOW_CHECK_THROWS((CoinsViewDB{other.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}}), DBError);
    }
    // The coins database comes first, so that the wrapper below masks the
    // records with its key, as the database's own would be.
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    }
    {
        DBWrapper raw{dir.Path()};
        raw.Write(key(junk), "junk");
        raw.Write(key(trailing), Str(Concat({Ser(coin), Hex("00")})));
        raw.Write(key(good), Str(Ser(coin)));
        raw.Write("B", Str(Run(0, 31)));
        raw.Write("H", Str(Ser(std::vector<uint256>{HashFrom(1)})));
    }
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
        FLOW_CHECK(db.GetCoin(good) == coin);
        FLOW_CHECK_THROWS(db.GetCoin(junk), DBError);
        FLOW_CHECK_THROWS(db.GetCoin(trailing), DBError);
        FLOW_CHECK_THROWS(db.HaveCoin(junk), DBError);
        FLOW_CHECK_THROWS(db.GetBestBlock(), DBError);
        FLOW_CHECK_THROWS(db.GetHeadBlocks(), DBError);
        CoinsViewCache cache{&db, true};
        FLOW_CHECK_THROWS(cache.SpendCoin(junk), DBError);
        FLOW_CHECK(!cache.HaveCoinInCache(junk) && cache.GetCacheSize() == 0);
    }
    // A coin's key cut short, or with a byte past the index, does not parse
    // either; the cursor passes on to the next.
    {
        DBWrapper raw{dir.Path()};
        raw.Erase(key(junk));
        raw.Erase(key(trailing));
        raw.Write(Str(Concat({Hex("43"), Run(0, 10)})), Str(Ser(coin)));
        raw.Write(key(junk) + '\0', Str(Ser(coin)));
    }
    CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    size_t parsed = 0, failed = 0;
    for (CoinsViewDBCursor cursor = db.Cursor(); cursor.Valid(); cursor.Next()) {
        try {
            if (cursor.Key() == good && cursor.Value() == coin) ++parsed;
        } catch (const DBError&) {
            ++failed;
        }
    }
    FLOW_CHECK(parsed == 1 && failed == 2);
}

FLOW_TEST(txdb, cursor)
{
    // The cursor visits every coin once, and nothing that is not a coin:
    // not the best block, and not a key that sorts before or after the coins.
    const TempDir dir{"txdb_cursor"};
    TestRng rng{"txdb cursor"};
    std::map<OutPoint, Coin> coins;
    for (int i = 0; i < 300; ++i) coins.emplace(RandomOutPoint(rng), RandomCoin(rng));
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    }
    {
        DBWrapper raw{dir.Path()};
        raw.Write("A", "before");
        raw.Write("D", "after");
    }
    CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    FLOW_CHECK(!db.Cursor().Valid());
    CoinsMap map = Changes(coins, {});
    db.BatchWrite(map, HashFrom(0x33), true);
    size_t visited = 0;
    for (CoinsViewDBCursor cursor = db.Cursor(); cursor.Valid(); cursor.Next()) {
        const auto it = coins.find(cursor.Key());
        FLOW_CHECK(it != coins.end() && it->second == cursor.Value());
        ++visited;
    }
    FLOW_CHECK_EQUAL(visited, coins.size());
}

FLOW_TEST(txdb, estimate_size)
{
    // The size counts the coins' tables and nothing else: next to none at
    // first, whatever sorts just before or after the coins. LevelDB moves its
    // write buffer to a table only when a write finds it full, so the writes
    // here go in small pieces.
    const TempDir dir{"txdb_size"};
    TestRng rng{"txdb size"};
    {
        CoinsViewDB db{dir.Path(), DBWrapper::Options{}, CoinsViewDB::Options{}};
    }
    {
        DBWrapper raw{dir.Path(), DBWrapper::Options::ForCache(256u << 10)};
        const std::string value(1000, 'v');
        for (int i = 0; i < 500; ++i) {
            raw.Write("B" + std::to_string(1000 + i), value);
            raw.Write("D" + std::to_string(1000 + i), value);
        }
    }
    const CoinsViewDB::Options options{.batch_write_bytes = 16u << 10, .after_partial_write = {}};
    CoinsViewDB db{dir.Path(), DBWrapper::Options::ForCache(256u << 10), options};
    // LevelDB estimates from each table's index, and in a table that holds
    // keys on both sides of the coins the separator after the last 'B'
    // block is "C", which sorts among the coins: that block, about 5 KB,
    // counts. How many tables hold both sides depends on when the
    // background compaction ran, so the estimate is a few such blocks at
    // most, against 500 KB on either side.
    FLOW_CHECK(db.EstimateSize() < 100'000);
    std::map<OutPoint, Coin> coins;
    for (int i = 0; i < 10'000; ++i) coins.emplace(RandomOutPoint(rng), RandomCoin(rng));
    CoinsMap map = Changes(coins, {});
    db.BatchWrite(map, HashFrom(0x44), true);
    // A coin record is about 80 bytes; most of them are past the write buffer.
    FLOW_CHECK(db.EstimateSize() > 400'000 && db.EstimateSize() < 1'200'000);
}

FLOW_TEST(txdb, cache_over_the_database)
{
    // Random adds, spends and reads through a cache over the database,
    // flushed and synced in small batches, with the database closed and
    // reopened now and then, against a reference map of the UTXO set.
    const TempDir dir{"txdb_simulation"};
    TestRng rng{"txdb simulation"};
    std::vector<OutPoint> outpoints;
    for (int i = 0; i < 500; ++i) outpoints.push_back(RandomOutPoint(rng));
    std::map<OutPoint, Coin> reference;
    const CoinsViewDB::Options options{.batch_write_bytes = 1024, .after_partial_write = {}};
    auto db = std::make_unique<CoinsViewDB>(dir.Path(), DBWrapper::Options{}, options);
    auto cache = std::make_unique<CoinsViewCache>(db.get(), true);
    size_t mismatches = 0, flushes = 0, syncs = 0, reopens = 0;
    for (uint32_t step = 0; step < 20'000; ++step) {
        const OutPoint& o = outpoints[rng.Below(outpoints.size())];
        const uint32_t choice = rng.Word() % 100;
        if (choice < 45) {
            if (reference.contains(o)) {
                Coin moved;
                if (!cache->SpendCoin(o, &moved) || moved != reference.at(o)) ++mismatches;
                reference.erase(o);
            } else {
                const Coin coin = RandomCoin(rng);
                cache->AddCoin(o, Coin{coin});
                reference.emplace(o, coin);
            }
        } else if (choice < 90) {
            const std::optional<Coin> coin = cache->GetCoin(o);
            const auto it = reference.find(o);
            if (coin.has_value() != (it != reference.end()) || (coin && *coin != it->second)) ++mismatches;
        } else if (choice < 95) {
            cache->Uncache(o);
        } else if (choice < 99) {
            cache->SetBestBlock(HashFrom(static_cast<uint8_t>(step)));
            if (rng.Word() % 2 == 0) {
                cache->Flush();
                ++flushes;
            } else {
                cache->Sync();
                ++syncs;
            }
        } else {
            cache->SetBestBlock(HashFrom(static_cast<uint8_t>(step)));
            cache->Flush();
            cache.reset();
            db.reset();
            db = std::make_unique<CoinsViewDB>(dir.Path(), DBWrapper::Options{}, options);
            if (db->GetBestBlock() != HashFrom(static_cast<uint8_t>(step))) ++mismatches;
            cache = std::make_unique<CoinsViewCache>(db.get(), true);
            ++reopens;
        }
    }
    cache->SetBestBlock(HashFrom(0xEE));
    cache->Flush();
    FLOW_CHECK_EQUAL(mismatches, 0u);
    FLOW_CHECK(ReadAll(*db) == reference);
    FLOW_CHECK(db->GetBestBlock() == HashFrom(0xEE) && db->GetHeadBlocks().empty());
    FLOW_CHECK(flushes > 200 && syncs > 200 && reopens > 100);
}
