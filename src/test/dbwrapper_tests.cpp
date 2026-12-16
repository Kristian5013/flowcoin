// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// dbwrapper tests: opening and closing, a single write and read, a batch of
// writes applied at once, an erase, an iterator forward and back and by
// seek, the data surviving a reopen, and a database that is closed or must
// already exist. Each test works in a temporary directory of its own.

#include <test/util/framework.h>

#include <dbwrapper.h>

#include <filesystem>
#include <string>
#include <vector>

using namespace flow;

namespace {

/** A directory of its own under the temporary directory, removed on scope
 *  exit, so that no test sees another's database. */
class TempDir
{
public:
    explicit TempDir(std::string_view name)
    {
        static int counter = 0;
        m_path = std::filesystem::temp_directory_path() / (std::string{name} + "_" + std::to_string(counter++));
        std::filesystem::create_directories(m_path);
    }
    ~TempDir() { std::filesystem::remove_all(m_path); }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    const std::string& Path() const { return m_path; }

private:
    std::string m_path;
};

/** Write every key and value, then read them all back through an iterator
 *  and check the order and the pairs. */
void CheckIteration(DBWrapper& db, const std::vector<std::pair<std::string, std::string>>& expected)
{
    for (const auto& [key, value] : expected) {
        FLOW_CHECK(db.Write(key, value));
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

FLOW_TEST(dbwrapper, open_and_close)
{
    const TempDir dir{"open_and_close"};
    DBWrapper db;
    FLOW_CHECK(!db.IsOpen());
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.IsOpen());
    db.Close();
    FLOW_CHECK(!db.IsOpen());
    // A database that is not there and may not be created does not open.
    DBWrapper strict;
    strict.Open(dir.Path() + "/absent", DBWrapper::Options{.create_if_missing = false});
    FLOW_CHECK(!strict.IsOpen());
    // Reopening what was created works, and Open closes what was held:
    // opening the same database a second time, without closing first, works.
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.IsOpen());
}

FLOW_TEST(dbwrapper, write_and_read)
{
    const TempDir dir{"write_and_read"};
    DBWrapper db;
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.Write("color", "green"));
    FLOW_CHECK(db.Write("number", "42"));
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
    FLOW_CHECK(db.Write("color", "blue"));
    FLOW_CHECK(db.Read("color", value));
    FLOW_CHECK_EQUAL(value, std::string{"blue"});
    // Keys and values are bytes, not C strings: NUL bytes survive.
    const std::string bin_key{"bi\0nary", 8};
    const std::string bin_value{"\0one\0", 5};
    FLOW_CHECK(db.Write(bin_key, bin_value));
    FLOW_CHECK(db.Read(bin_key, value));
    FLOW_CHECK_EQUAL(value, bin_value);
}

FLOW_TEST(dbwrapper, batch)
{
    const TempDir dir{"batch"};
    DBWrapper db;
    FLOW_CHECK(db.Open(dir.Path()));
    DBBatch batch = db.MakeBatch();
    FLOW_CHECK(batch.Empty());
    batch.Write("a", "1");
    FLOW_CHECK(!batch.Empty());
    batch.Write("b", "2");
    batch.Erase("c");
    // Nothing is applied until the flush.
    std::string value;
    FLOW_CHECK(!db.Read("a", value));
    FLOW_CHECK(batch.Flush());
    FLOW_CHECK(db.Read("a", value));
    FLOW_CHECK_EQUAL(value, std::string{"1"});
    FLOW_CHECK(db.Read("b", value));
    FLOW_CHECK_EQUAL(value, std::string{"2"});
    // The erase took effect too.
    FLOW_CHECK(db.Write("c", "3"));
    DBBatch erase = db.MakeBatch();
    FLOW_CHECK(erase.Empty());
    erase.Erase("c");
    FLOW_CHECK(!erase.Empty());
    FLOW_CHECK(erase.Flush());
    FLOW_CHECK(!db.Read("c", value));
}

FLOW_TEST(dbwrapper, erase)
{
    const TempDir dir{"erase"};
    DBWrapper db;
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.Write("key", "value"));
    std::string value;
    FLOW_CHECK(db.Read("key", value));
    FLOW_CHECK(db.Erase("key"));
    FLOW_CHECK(!db.Read("key", value));
    // Erasing a key that is not there succeeds.
    FLOW_CHECK(db.Erase("absent"));
}

FLOW_TEST(dbwrapper, iterate_forward_and_back)
{
    const TempDir dir{"iterate"};
    DBWrapper db;
    FLOW_CHECK(db.Open(dir.Path()));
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

FLOW_TEST(dbwrapper, persists_across_reopen)
{
    const TempDir dir{"persist"};
    {
        DBWrapper db;
        FLOW_CHECK(db.Open(dir.Path()));
        FLOW_CHECK(db.Write("survives", "yes"));
        DBBatch batch = db.MakeBatch();
        batch.Write("batched", "too");
        FLOW_CHECK(batch.Flush());
    }
    DBWrapper reopened;
    FLOW_CHECK(reopened.Open(dir.Path(), DBWrapper::Options{.create_if_missing = false}));
    std::string value;
    FLOW_CHECK(reopened.Read("survives", value));
    FLOW_CHECK_EQUAL(value, std::string{"yes"});
    FLOW_CHECK(reopened.Read("batched", value));
    FLOW_CHECK_EQUAL(value, std::string{"too"});
}

FLOW_TEST(dbwrapper, closed_database)
{
    const TempDir dir{"closed"};
    DBWrapper db;
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.Write("key", "value"));
    DBBatch batch = db.MakeBatch();
    batch.Write("other", "value");
    FLOW_CHECK(batch.Flush());
    {
        // An iterator works while the database is open, and is destroyed
        // before the close: it borrows the database, it does not own it.
        DBIterator it = db.MakeIterator();
        it.SeekToFirst();
        FLOW_CHECK(it.Valid());
        FLOW_CHECK_EQUAL(std::string{it.Key()}, std::string{"key"});
    }
    db.Close();
    // Every operation on a closed database reports false or empty.
    std::string value;
    FLOW_CHECK(!db.Read("key", value));
    FLOW_CHECK(!db.Write("key", "value"));
    FLOW_CHECK(!db.Erase("key"));
    // A batch made from a closed database flushes false.
    DBBatch orphan = db.MakeBatch();
    orphan.Write("x", "y");
    FLOW_CHECK(!orphan.Flush());
    DBIterator empty = db.MakeIterator();
    FLOW_CHECK(!empty.Valid());
    FLOW_CHECK(empty.Key().empty());
    // Reopening brings the data back, the batched write included.
    FLOW_CHECK(db.Open(dir.Path()));
    FLOW_CHECK(db.Read("key", value));
    FLOW_CHECK_EQUAL(value, std::string{"value"});
    FLOW_CHECK(db.Read("other", value));
    FLOW_CHECK_EQUAL(value, std::string{"value"});
}

FLOW_TEST(dbwrapper, error_if_exists)
{
    const TempDir dir{"error_if_exists"};
    const std::string path = dir.Path();
    // error_if_exists raises an error when the database already exists, so it
    // creates one where there is none.
    DBWrapper db;
    FLOW_CHECK(db.Open(path, DBWrapper::Options{.create_if_missing = true, .error_if_exists = true}));
    FLOW_CHECK(db.Write("key", "value"));
    db.Close();
    // Now it exists, and the same options refuse to open it again.
    FLOW_CHECK(!db.Open(path, DBWrapper::Options{.create_if_missing = true, .error_if_exists = true}));
    // Without that demand it opens, and the data is there.
    FLOW_CHECK(db.Open(path));
    std::string value;
    FLOW_CHECK(db.Read("key", value));
    FLOW_CHECK_EQUAL(value, std::string{"value"});
}
