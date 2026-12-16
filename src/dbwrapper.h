// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The dbwrapper (doc/SPEC.md, section 4): batched writes and iterators over
// the vendored LevelDB, the storage of the block index, the UTXO set and the
// coins. After Bitcoin Core's dbwrapper, narrowed to what the chainstate
// needs; it grows with steps 3b to 3d.

#ifndef FLOWCOIN_DBWRAPPER_H
#define FLOWCOIN_DBWRAPPER_H

#include <leveldb/db.h>
#include <leveldb/iterator.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

namespace flow {

/** One atomic batch of writes: the puts and erases accumulated between
 *  MakeBatch and Flush, applied together or not at all, after Bitcoin
 *  Core's DBBatch. A batch is move-only and belongs to the DBWrapper it came
 *  from, so it must be flushed before that wrapper is closed. */
class DBBatch
{
public:
    DBBatch() = default;
    ~DBBatch();
    DBBatch(DBBatch&&) noexcept;
    DBBatch& operator=(DBBatch&&) noexcept;
    DBBatch(const DBBatch&) = delete;
    DBBatch& operator=(const DBBatch&) = delete;

    /** Queue a write of key to value. */
    void Write(std::string_view key, std::string_view value);
    /** Queue the erasure of key. */
    void Erase(std::string_view key);
    /** Whether nothing has been queued since the batch was made. */
    bool Empty() const noexcept { return !m_queued; }

    /** Apply the batch to the database it came from. False when the database
     *  is gone or the write failed; the batch keeps its writes either way. */
    bool Flush();

private:
    friend class DBWrapper;
    DBBatch(std::unique_ptr<leveldb::WriteBatch> batch, leveldb::DB* db) noexcept;
    std::unique_ptr<leveldb::WriteBatch> m_batch;
    leveldb::DB* m_db{nullptr};
    bool m_queued{false};
};

/** An ordered cursor over a database, after Bitcoin Core's DBIterator. The
 *  keys and values it returns are views into the iterator, valid until the
 *  next Seek, Next or Prev. An iterator must not outlive the DBWrapper it
 *  came from. */
class DBIterator
{
public:
    DBIterator() = default;
    ~DBIterator();
    DBIterator(DBIterator&&) noexcept;
    DBIterator& operator=(DBIterator&&) noexcept;
    DBIterator(const DBIterator&) = delete;
    DBIterator& operator=(const DBIterator&) = delete;

    void SeekToFirst();
    void SeekToLast();
    /** Position at key, or at the next key above it. */
    void Seek(std::string_view key);
    void Next();
    void Prev();
    /** Whether the iterator sits on a key. False once it has run off either
     *  end, and false for an iterator of a database that is not open. */
    bool Valid() const;
    /** The key and value at the iterator, empty when it is not Valid. */
    std::string_view Key() const;
    std::string_view Value() const;

private:
    friend class DBWrapper;
    explicit DBIterator(std::unique_ptr<leveldb::Iterator> iter) noexcept;
    std::unique_ptr<leveldb::Iterator> m_iter;
};

/** A LevelDB database: open it, read a key, write a batch, iterate it. The
 *  storage of the chainstate (doc/SPEC.md, section 4), after Bitcoin Core's
 *  DBWrapper. */
class DBWrapper
{
public:
    DBWrapper() = default;
    ~DBWrapper();
    DBWrapper(DBWrapper&&) noexcept;
    DBWrapper& operator=(DBWrapper&&) noexcept;
    DBWrapper(const DBWrapper&) = delete;
    DBWrapper& operator=(const DBWrapper&) = delete;

    /** How to open the database. create_if_missing makes a new one at a path
     *  that is not there yet; error_if_exists refuses one that is. The rest
     *  are LevelDB's own tuning knobs at their defaults. */
    struct Options {
        bool create_if_missing{true};
        bool error_if_exists{false};
        bool paranoid_checks{true};
        size_t write_buffer_size{4u << 20};
        int max_open_files{-1};
    };

    /** Open or create the database at path. False when it cannot be opened,
     *  which Close also reports through IsOpen. Closes any database this
     *  wrapper already holds. */
    bool Open(const std::string& path, const Options& options);
    /** Open with the default Options. A default argument could not name
     *  Options{} here, whose defaults are not ready before the enclosing
     *  class is complete; the body of this member is. */
    bool Open(const std::string& path) { return Open(path, Options{}); }
    /** Close the database, invalidating its batches and iterators. */
    void Close();
    bool IsOpen() const noexcept { return m_db != nullptr; }

    /** Read key into value. False when the key is absent or the read fails;
     *  value is untouched then. */
    bool Read(std::string_view key, std::string& value) const;
    /** Write one key, on its own and atomically. */
    bool Write(std::string_view key, std::string_view value);
    /** Erase one key, on its own and atomically. */
    bool Erase(std::string_view key);

    /** A batch of writes against this database. */
    DBBatch MakeBatch();
    /** An iterator over this database, at its first key until moved. Empty
     *  when the database is not open. */
    DBIterator MakeIterator();

private:
    std::unique_ptr<leveldb::DB> m_db;
};

} // namespace flow

#endif // FLOWCOIN_DBWRAPPER_H
