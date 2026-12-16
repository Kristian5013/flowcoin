// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// dbwrapper tests: the constructor and the errors that throw, a single write
// and read, a read that fails and is not an absence, a write that fails and
// is not silent, a batch applied by the wrapper, a batch that outlives the
// wrapper, an erase, an iterator forward and back and by seek, and the data
// surviving a reopen. Each test works in a temporary directory of its own.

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
    // LevelDB clips the write buffer to no less than 64 KiB, so the values are
    // made large enough that each write pushes the key before it out of the
    // memtable into a table of its own on disk. The third write waits for the
    // first key's flush, so k0 is settled in a table of its own.
    const std::string big(100 * 1024, 'x');
    {
        DBWrapper db{dir.Path(), DBWrapper::Options{.write_buffer_size = 64 * 1024}};
        db.Write("k0", big);
        db.Write("k1", big);
        db.Write("k2", big);
    }
    // Open afresh while the tables are still readable. A new wrapper carries no
    // table cache, and opening recovers the write-ahead log into the memtable,
    // so k1 and k2 come back there; k0 stays in the table it was flushed to.
    DBWrapper db{dir.Path()};
    // Make every table unreadable.
    for (const auto& entry : std::filesystem::directory_iterator(dir.Path())) {
        if (entry.path().extension() == ".ldb") {
            std::filesystem::permissions(entry.path(), std::filesystem::perms::none);
        }
    }
    // k0 is in a table, not in the memtable the log was recovered into, so
    // reading it opens that table from disk — and the table cannot be read. The
    // failure is a DBError, not the false of an absent key.
    std::string value;
    FLOW_CHECK_THROWS(db.Read("k0", value), DBError);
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

// A write the database cannot carry out is a DBError, not a silent false. The
// directory is made read-only, so the next write that needs a new table or log
// fails, and so does the batch and the erase.
FLOW_TEST(dbwrapper, write_failure_is_not_silent)
{
    const TempDir dir{"write_failure"};
    const std::string sub = dir.Path() + "/ro";
    std::filesystem::create_directories(sub);
    DBWrapper db{sub, DBWrapper::Options{.write_buffer_size = 64 * 1024}};
    // A 100 KiB value fills the memtable past the 64 KiB buffer, so the next
    // write must switch memtables and open a new log — in a directory that is
    // now read-only, which it cannot.
    const std::string big(100 * 1024, 'x');
    db.Write("k0", big);
    std::filesystem::permissions(sub, std::filesystem::perms::owner_read | std::filesystem::perms::owner_exec);
    FLOW_CHECK_THROWS(db.Write("k1", big), DBError);
    DBBatch batch;
    batch.Write("k2", big);
    FLOW_CHECK_THROWS(db.WriteBatch(batch), DBError);
    FLOW_CHECK_THROWS(db.Erase("k0"), DBError);
    std::filesystem::permissions(sub, std::filesystem::perms::owner_all);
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
