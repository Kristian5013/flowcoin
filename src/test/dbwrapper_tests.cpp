// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// dbwrapper tests: the constructor and the errors that throw, a single write
// and read, a read of rotted data and of a vanished table that are failures
// and not absences, a write that fails and is not silent, a batch applied by
// the wrapper, a batch that outlives the wrapper, an erase, an iterator
// forward and back and by seek, and the data surviving a reopen. Each test
// works in a temporary directory of its own.

#include <test/util/framework.h>
#include <test/util/rawdb.h>
#include <test/util/tempdir.h>

#include <dbwrapper.h>
#include <util/obfuscation.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

/** Write every key and value, then read them all back through an iterator
 *  and check the order and the pairs. */
void CheckIteration(DBWrapper& db, const std::vector<std::pair<std::string, std::string>>& expected)
{
    for (const auto& [key, value] : expected) {
        db.Write(key, value);
    }
    std::vector<std::string> keys;
    std::vector<std::string> values;
    DBIterator it = db.MakeIterator();
    it.SeekToFirst();
    for (; it.Valid(); it.Next()) {
        keys.push_back(std::string{it.Key()});
        values.push_back(std::string{it.Value()});
    }
    FLOW_CHECK_EQUAL(keys.size(), expected.size());
    for (size_t i = 0; i < expected.size(); ++i) {
        FLOW_CHECK_EQUAL(keys[i], expected[i].first);
        FLOW_CHECK_EQUAL(values[i], expected[i].second);
    }
}

} // namespace

FLOW_TEST(dbwrapper, construct_and_use)
{
    const TempDir dir{"construct"};
    // A database that is not there and may not be created does not open.
    FLOW_CHECK_THROWS(DBWrapper(dir.Path() + "/absent", DBWrapper::Options{.create_if_missing = false}), DBError);
    // It opens and is used.
    DBWrapper db{dir.Path()};
    db.Write("key", "value");
    std::string value;
    FLOW_CHECK(db.Read("key", value));
    FLOW_CHECK_EQUAL(value, std::string{"value"});
    // The database is locked while a wrapper holds it: a second one, on the
    // same path, does not open.
    FLOW_CHECK_THROWS(DBWrapper(dir.Path()), DBError);
}

// The bloom filter and the block cache are knobs: with both off, LevelDB's own
// defaults take over and the database still works.
FLOW_TEST(dbwrapper, options_variations)
{
    const TempDir dir{"options"};
    DBWrapper db{dir.Path(), DBWrapper::Options{.bloom_bits_per_key = 0, .block_cache_size = 0}};
    db.Write("a", "1");
    std::string value;
    FLOW_CHECK(db.Read("a", value));
    FLOW_CHECK_EQUAL(value, std::string{"1"});
}

FLOW_TEST(dbwrapper, options_for_cache_and_estimate_size)
{
    // ForCache gives half the memory to the block cache and a quarter to the
    // write buffer, and leaves the rest at the defaults.
    const DBWrapper::Options options = DBWrapper::Options::ForCache(64u << 20);
    FLOW_CHECK_EQUAL(options.block_cache_size, size_t{32u << 20});
    FLOW_CHECK_EQUAL(options.write_buffer_size, size_t{16u << 20});
    FLOW_CHECK_EQUAL(options.max_file_size, size_t{32u << 20});
    FLOW_CHECK_EQUAL(options.bloom_bits_per_key, 10);
    // The size of a range counts the tables written, not the write buffer:
    // with a 64 KiB buffer, LevelDB's smallest, most of a megabyte of values
    // reaches the tables.
    const TempDir dir{"estimate_size"};
    DBWrapper db{dir.Path(), DBWrapper::Options::ForCache(256u << 10)};
    FLOW_CHECK_EQUAL(db.EstimateSize("a", "c"), 0u);
    const std::string value(1000, 'v');
    for (int i = 0; i < 1000; ++i) db.Write("b" + std::to_string(1000 + i), value);
    const size_t inside = db.EstimateSize("a", "c");
    FLOW_CHECK(inside >= 500'000 && inside <= 1'100'000);
    FLOW_CHECK_EQUAL(db.EstimateSize("c", "d"), 0u);
}

FLOW_TEST(dbwrapper, obfuscation)
{
    // A new database asked to mask its values draws a random key and keeps
    // it, unmasked, under Bitcoin Core's record. Every other value lies on
    // disk masked, and reads and iterators see it plain; reopened without
    // obfuscate, the database is still read with its key.
    const TempDir dir{"obfuscation"};
    const std::string single{"the value of a single write"};
    const std::string batched{"a value in a batch, longer than a word"};
    std::array<uint8_t, 8> key{};
    {
        DBWrapper db{dir.Path(), DBWrapper::Options{.obfuscate = true}};
        FLOW_CHECK(static_cast<bool>(db.GetObfuscation()));
        std::ranges::copy(db.GetObfuscation().Key(), key.begin());
        db.Write("single", single);
        DBBatch batch{db};
        batch.Write("batched", batched);
        db.WriteBatch(batch);
        std::string value;
        FLOW_CHECK(db.Read("single", value) && value == single);
        FLOW_CHECK(db.Read("batched", value) && value == batched);
        DBIterator it = db.MakeIterator();
        it.Seek("a");
        FLOW_CHECK(it.Valid() && it.Key() == "batched" && it.Value() == batched);
        it.Next();
        FLOW_CHECK(it.Valid() && it.Key() == "single" && it.Value() == single);
    }
    const std::map<std::string, std::string> raw = RawRecords(dir.Path());
    const std::string key_bytes{reinterpret_cast<const char*>(key.data()), key.size()};
    FLOW_CHECK_EQUAL(raw.size(), 3u);
    FLOW_CHECK(raw.at(OBFUSCATION_KEY_RECORD) == "\x08" + key_bytes);
    FLOW_CHECK(raw.at("single") == Masked(single, key) && raw.at("single") != single);
    FLOW_CHECK(raw.at("batched") == Masked(batched, key));
    {
        DBWrapper db{dir.Path()};
        FLOW_CHECK(db.GetObfuscation() == Obfuscation{key});
        std::string value;
        FLOW_CHECK(db.Read("single", value) && value == single);
    }
    // Not asked to, a database keeps no key; asked to, one that already
    // holds data and no key is refused, and so is a key record of the
    // wrong size or with the wrong length before the key.
    const TempDir plain{"obfuscation_plain"};
    {
        DBWrapper db{plain.Path()};
        FLOW_CHECK(!db.GetObfuscation());
        db.Write("k", "v");
    }
    FLOW_CHECK(!RawRecords(plain.Path()).contains(OBFUSCATION_KEY_RECORD));
    FLOW_CHECK_THROWS((DBWrapper{plain.Path(), DBWrapper::Options{.obfuscate = true}}), DBError);
    const TempDir short_key{"obfuscation_short"}, bad_length{"obfuscation_length"};
    RawWrite(short_key.Path(), OBFUSCATION_KEY_RECORD, "\x08" "1234567");
    FLOW_CHECK_THROWS((DBWrapper{short_key.Path()}), DBError);
    RawWrite(bad_length.Path(), OBFUSCATION_KEY_RECORD, "\x07" "12345678");
    FLOW_CHECK_THROWS((DBWrapper{bad_length.Path()}), DBError);
    // A batch masks with the key of the database it was made for, and only
    // that database takes it: not another one, and not a batch made for none.
    const TempDir dir_a{"obfuscation_a"}, dir_b{"obfuscation_b"};
    DBWrapper db_a{dir_a.Path(), DBWrapper::Options{.obfuscate = true}};
    DBWrapper db_b{dir_b.Path(), DBWrapper::Options{.obfuscate = true}};
    DBBatch for_a{db_a};
    for_a.Write("k", "v");
    FLOW_CHECK_THROWS(db_b.WriteBatch(for_a), std::logic_error);
    DBBatch for_none;
    for_none.Write("k", "v");
    FLOW_CHECK_THROWS(db_a.WriteBatch(for_none), std::logic_error);
    db_a.WriteBatch(for_a);
    std::string value;
    FLOW_CHECK(db_a.Read("k", value) && value == "v" && !db_b.Read("k", value));
}

FLOW_TEST(dbwrapper, write_and_read)
{
    const TempDir dir{"write_and_read"};
    DBWrapper db{dir.Path()};
    db.Write("color", "green");
    db.Write("number", "42");
    std::string value;
    FLOW_CHECK(db.Read("color", value));
    FLOW_CHECK_EQUAL(value, std::string{"green"});
    FLOW_CHECK(db.Read("number", value));
    FLOW_CHECK_EQUAL(value, std::string{"42"});
    // An absent key reads false and leaves the value untouched.
    value = "untouched";
    FLOW_CHECK(!db.Read("absent", value));
    FLOW_CHECK_EQUAL(value, std::string{"untouched"});
    // Overwriting replaces.
    db.Write("color", "blue");
    FLOW_CHECK(db.Read("color", value));
    FLOW_CHECK_EQUAL(value, std::string{"blue"});
    // Keys and values are bytes, not C strings: NUL bytes survive.
    const std::string bin_key{"bi\0nary", 8};
    const std::string bin_value{"\0one\0", 5};
    db.Write(bin_key, bin_value);
    FLOW_CHECK(db.Read(bin_key, value));
    FLOW_CHECK_EQUAL(value, bin_value);
}

// A read that fails is not a read of an absent key: the chainstate must stop,
// not treat a coin it could not read as a spent one.
FLOW_TEST(dbwrapper, read_failure_is_not_absence)
{
    const TempDir dir{"read_failure"};
    {
        DBWrapper db{dir.Path()};
        db.Write("coin", "value=50.00000000 FLC");
    }
    // Reopen: recovery writes the log into a table, so the coin is on disk.
    {
        DBWrapper db{dir.Path()};
    }
    // Let two bytes of the value rot inside the table on disk.
    bool corrupted = false;
    for (const auto& entry : std::filesystem::directory_iterator(dir.Path())) {
        if (entry.path().extension() != ".ldb") continue;
        std::fstream file(entry.path(), std::ios::in | std::ios::out | std::ios::binary);
        std::string data{(std::istreambuf_iterator<char>(file)), {}};
        const auto at = data.find("50.00000000");
        if (at != std::string::npos) {
            file.seekp(static_cast<std::streamoff>(at));
            file.put('9');
            file.put('9');
            corrupted = true;
        }
    }
    FLOW_CHECK(corrupted);
    // A cold wrapper reads the table and checks its checksums. The damaged
    // block is a failure — Read throws DBError rather than handing back the
    // coin at its new, wrong value.
    DBWrapper db{dir.Path()};
    std::string value;
    FLOW_CHECK_THROWS(db.Read("coin", value), DBError);
}

// A table that is gone from under an open database is a failure to read, not
// an absent key: LevelDB reports the missing file as a NotFound that carries
// the path, while a key that was never there is a NotFound with none.
FLOW_TEST(dbwrapper, vanishing_table_is_not_absence)
{
    const TempDir dir{"vanish"};
    {
        DBWrapper db{dir.Path()};
        db.Write("coin", "50 FLC");
    }
    {
        DBWrapper db{dir.Path()}; // recovery writes the log into a table
    }
    DBWrapper db{dir.Path()};
    for (const auto& entry : std::filesystem::directory_iterator(dir.Path())) {
        if (entry.path().extension() == ".ldb") {
            std::filesystem::remove(entry.path());
        }
    }
    std::string value;
    FLOW_CHECK_THROWS(db.Read("coin", value), DBError);
}

FLOW_TEST(dbwrapper, batch)
{
    const TempDir dir{"batch"};
    DBWrapper db{dir.Path()};
    DBBatch batch;
    FLOW_CHECK(batch.Empty());
    batch.Write("a", "1");
    FLOW_CHECK(!batch.Empty());
    batch.Write("b", "2");
    batch.Erase("c");
    // Nothing is applied until the wrapper applies the batch.
    std::string value;
    FLOW_CHECK(!db.Read("a", value));
    db.WriteBatch(batch);
    FLOW_CHECK(db.Read("a", value));
    FLOW_CHECK_EQUAL(value, std::string{"1"});
    FLOW_CHECK(db.Read("b", value));
    FLOW_CHECK_EQUAL(value, std::string{"2"});
    // The erase took effect too.
    db.Write("c", "3");
    DBBatch erase;
    FLOW_CHECK(erase.Empty());
    erase.Erase("c");
    FLOW_CHECK(!erase.Empty());
    db.WriteBatch(erase);
    FLOW_CHECK(!db.Read("c", value));
}

// A batch holds no reference to a database: it outlives the wrapper it is
// applied with, and can be made before any wrapper exists.
FLOW_TEST(dbwrapper, batch_outlives_wrapper)
{
    const TempDir dir{"batch_outlives"};
    DBBatch batch;
    batch.Write("d", "4");
    {
        DBWrapper db{dir.Path()};
        db.Write("e", "5");
    }
    DBWrapper reopened{dir.Path()};
    reopened.WriteBatch(batch);
    std::string value;
    FLOW_CHECK(reopened.Read("d", value));
    FLOW_CHECK_EQUAL(value, std::string{"4"});
    FLOW_CHECK(reopened.Read("e", value));
    FLOW_CHECK_EQUAL(value, std::string{"5"});
}

// A batch can be sized and cleared before it is flushed, so the UTXO cache can
// flush in pieces and re-use the batch; and a batch can be written in sync.
FLOW_TEST(dbwrapper, batch_clear_size_and_sync)
{
    const TempDir dir{"batch_clear"};
    DBWrapper db{dir.Path()};
    DBBatch batch;
    const size_t empty_size = batch.Size();
    batch.Write("a", "1");
    FLOW_CHECK(batch.Size() > empty_size);
    batch.Clear();
    FLOW_CHECK(batch.Empty());
    FLOW_CHECK_EQUAL(batch.Size(), empty_size);
    // A cleared batch applies nothing.
    db.WriteBatch(batch);
    std::string value;
    FLOW_CHECK(!db.Read("a", value));
    // A synchronous batch applies.
    batch.Write("a", "1");
    db.WriteBatch(batch, true);
    FLOW_CHECK(db.Read("a", value));
    FLOW_CHECK_EQUAL(value, std::string{"1"});
}

// A write the database cannot carry out is a DBError, not a silent false. The
// database's directory is taken away from under it, so a write that needs a
// new log file cannot make one — and whoever the user is, root included.
FLOW_TEST(dbwrapper, write_failure_is_not_silent)
{
    const TempDir dir{"write_failure"};
    DBWrapper db{dir.Path(), DBWrapper::Options{.write_buffer_size = 64 * 1024}};
    std::filesystem::remove_all(dir.Path());
    const std::string big(32 * 1024, 'x');
    db.Write("k0", big);
    db.Write("k1", big);
    // Two 32 KiB values fill the 64 KiB buffer; the third write switches
    // memtables and needs a new log file in a directory that is no longer
    // there. So does the batch and the erase.
    FLOW_CHECK_THROWS(db.Write("k2", big), DBError);
    DBBatch batch;
    batch.Write("k3", big);
    FLOW_CHECK_THROWS(db.WriteBatch(batch), DBError);
    FLOW_CHECK_THROWS(db.Erase("k0"), DBError);
}

FLOW_TEST(dbwrapper, erase)
{
    const TempDir dir{"erase"};
    DBWrapper db{dir.Path()};
    db.Write("key", "value");
    std::string value;
    FLOW_CHECK(db.Read("key", value));
    db.Erase("key");
    FLOW_CHECK(!db.Read("key", value));
    // Erasing a key that is not there succeeds.
    db.Erase("absent");
}

FLOW_TEST(dbwrapper, iterate_forward_and_back)
{
    const TempDir dir{"iterate"};
    DBWrapper db{dir.Path()};
    // An iterator that was default made or moved from sits on nothing.
    DBIterator empty;
    FLOW_CHECK(!empty.Valid());
    FLOW_CHECK(empty.Key().empty());
    FLOW_CHECK(empty.Value().empty());

    const std::vector<std::pair<std::string, std::string>> expected = {
        {"apple", "1"}, {"banana", "2"}, {"cherry", "3"}, {"date", "4"},
    };
    CheckIteration(db, expected);

    // Seek lands on the key, or on the next one above it.
    DBIterator it = db.MakeIterator();
    it.Seek("banana");
    FLOW_CHECK(it.Valid());
    FLOW_CHECK_EQUAL(std::string{it.Key()}, std::string{"banana"});
    it.Seek("blueberry");
    FLOW_CHECK(it.Valid());
    FLOW_CHECK_EQUAL(std::string{it.Key()}, std::string{"cherry"});
    it.Seek("zzz");
    FLOW_CHECK(!it.Valid());

    // Back from the last key.
    it.SeekToLast();
    FLOW_CHECK(it.Valid());
    FLOW_CHECK_EQUAL(std::string{it.Key()}, std::string{"date"});
    it.Prev();
    FLOW_CHECK_EQUAL(std::string{it.Key()}, std::string{"cherry"});
    // Before the first key.
    it.SeekToFirst();
    it.Prev();
    FLOW_CHECK(!it.Valid());
    FLOW_CHECK(it.Key().empty());
}

// An iterator that meets a rotted block throws, instead of skipping it: the
// same hole Read had, for the coins now and for the block index in 3c.
FLOW_TEST(dbwrapper, iterator_failure_is_not_skip)
{
    const TempDir dir{"iter_failure"};
    const std::string filler(1024, 'x');
    {
        DBWrapper db{dir.Path(), DBWrapper::Options{.write_buffer_size = 64 * 1024}};
        for (int i = 0; i < 200; ++i) {
            db.Write("key" + std::to_string(i), filler);
        }
    }
    {
        DBWrapper db{dir.Path()}; // recovery writes the log into a table
    }
    // Let a byte of a table's data rot.
    bool corrupted = false;
    for (const auto& entry : std::filesystem::directory_iterator(dir.Path())) {
        if (entry.path().extension() != ".ldb") continue;
        std::fstream file(entry.path(), std::ios::in | std::ios::out | std::ios::binary);
        std::string data{(std::istreambuf_iterator<char>(file)), {}};
        if (data.size() > 4) {
            const auto at = data.size() / 4;
            file.seekp(static_cast<std::streamoff>(at));
            file.put(static_cast<char>(data[at] ^ 0x01));
            corrupted = true;
        }
    }
    FLOW_CHECK(corrupted);
    DBWrapper db{dir.Path()};
    DBIterator it = db.MakeIterator();
    bool threw = false;
    try {
        it.SeekToFirst();
        for (; it.Valid(); it.Next()) {
            std::string consumed{it.Key()};
        }
    } catch (const DBError&) {
        threw = true;
    }
    FLOW_CHECK(threw);
}

FLOW_TEST(dbwrapper, persists_across_reopen)
{
    const TempDir dir{"persist"};
    {
        DBWrapper db{dir.Path()};
        db.Write("survives", "yes");
        DBBatch batch;
        batch.Write("batched", "too");
        db.WriteBatch(batch);
    }
    DBWrapper reopened{dir.Path(), DBWrapper::Options{.create_if_missing = false}};
    std::string value;
    FLOW_CHECK(reopened.Read("survives", value));
    FLOW_CHECK_EQUAL(value, std::string{"yes"});
    FLOW_CHECK(reopened.Read("batched", value));
    FLOW_CHECK_EQUAL(value, std::string{"too"});
}

FLOW_TEST(dbwrapper, error_if_exists)
{
    const TempDir dir{"error_if_exists"};
    // error_if_exists raises an error when the database already exists, so it
    // creates one where there is none.
    {
        DBWrapper first{dir.Path(), DBWrapper::Options{.error_if_exists = true}};
        first.Write("key", "value");
    }
    FLOW_CHECK_THROWS(DBWrapper(dir.Path(), DBWrapper::Options{.error_if_exists = true}), DBError);
    // Without that demand it opens, and the data is there.
    DBWrapper db{dir.Path()};
    std::string value;
    FLOW_CHECK(db.Read("key", value));
    FLOW_CHECK_EQUAL(value, std::string{"value"});
}
