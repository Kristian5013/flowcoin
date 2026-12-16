// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The dbwrapper (doc/SPEC.md, section 4): the FlowCoin face over the vendored
// LevelDB. After Bitcoin Core's dbwrapper, narrowed to what the chainstate
// needs; it grows with steps 3b to 3d.

#ifndef FLOWCOIN_DBWRAPPER_H
#define FLOWCOIN_DBWRAPPER_H

#include <leveldb/cache.h>
#include <leveldb/db.h>
#include <leveldb/filter_policy.h>
#include <leveldb/iterator.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>
#include <leveldb/write_batch.h>
#include <util/obfuscation.h>

#include <cstddef>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

namespace flow {

class DBWrapper;

/** A database failure that is not a missing key: a read, write or flush that
 *  the database could not carry out. The chainstate stops on it, as a node
 *  stops on Bitcoin Core's dbwrapper_error, rather than carrying on as if the
 *  key were simply absent. */
class DBError : public std::runtime_error
{
public:
    explicit DBError(const std::string& message) : std::runtime_error{message} {}
};

/** One atomic batch of writes: the puts and erases accumulated between
 *  WriteBatch calls, applied together or not at all, after Bitcoin Core's
 *  CDBBatch. A batch is move-only and holds no reference to a database, so it
 *  outlives the DBWrapper it is applied with. It masks the values it is given
 *  with the obfuscation key of the database it was made for, and only a
 *  database with that key takes it; a batch made with no database is for
 *  one that masks nothing. */
class DBBatch
{
public:
    DBBatch() = default;
    explicit DBBatch(const DBWrapper& db);
    ~DBBatch();
    DBBatch(DBBatch&&) noexcept;
    DBBatch& operator=(DBBatch&&) noexcept;
    DBBatch(const DBBatch&) = delete;
    DBBatch& operator=(const DBBatch&) = delete;

    /** Queue a write of key to value. */
    void Write(std::string_view key, std::string_view value);
    /** Queue the erasure of key. */
    void Erase(std::string_view key);
    /** Whether nothing has been queued. */
    bool Empty() const noexcept { return !m_queued; }
    /** Discard what is queued, so the batch can be filled and applied again —
     *  the UTXO cache flushes in pieces this way. */
    void Clear();
    /** An estimate of the bytes this batch would change the database by, for
     *  deciding when to flush it. */
    size_t Size() const;

private:
    friend class DBWrapper;
    std::unique_ptr<leveldb::WriteBatch> m_batch{std::make_unique<leveldb::WriteBatch>()};
    bool m_queued{false};
    Obfuscation m_obfuscation;
    std::string m_masked;
};

/** An ordered cursor over a database, after Bitcoin Core's DBIterator. The
 *  keys and values it returns are views into the iterator, valid until the
 *  next Seek, Next or Prev, and a value until the next Value. An iterator
 *  unmasks the values of a database that masks them. It borrows the database
 *  it was made from: it must be destroyed before that DBWrapper, or LevelDB
 *  trips an assert on the way down. Seek, Next and Prev throw DBError when a
 *  block read fails — LevelDB's iterator would record the error and skip the
 *  block, and a rotted block must be a failure, not a key quietly passed
 *  over. */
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
     *  end, and false for an iterator that was moved from. */
    bool Valid() const;
    /** The key and value at the iterator, empty when it is not Valid. */
    std::string_view Key() const;
    std::string_view Value() const;

private:
    friend class DBWrapper;
    DBIterator(std::unique_ptr<leveldb::Iterator> iter, const Obfuscation& obfuscation) noexcept;
    std::unique_ptr<leveldb::Iterator> m_iter;
    Obfuscation m_obfuscation;
    mutable std::string m_value;
};

/** A LevelDB database, after Bitcoin Core's DBWrapper: the constructor opens
 *  it and throws DBError when it cannot, and there is no Close, so a database
 *  lives exactly as long as the wrapper that holds it. It is not moved either:
 *  move assignment would close the target's database under its live iterators,
 *  as Bitcoin Core's, which is held in a unique_ptr, is not. The storage of
 *  the chainstate (doc/SPEC.md, section 4). */
class DBWrapper
{
public:
    /** How to open the database. create_if_missing makes a new one at a path
     *  that is not there yet; error_if_exists refuses one that is. The rest
     *  are LevelDB's tuning knobs: open files at LevelDB's own default, which
     *  is what Bitcoin Core leaves; a 32 MiB maximum table file, longer than
     *  LevelDB's 2 MiB so the chainstate writes fewer, longer tables; a bloom
     *  filter of so many bits per key, which turns most coin lookups into one
     *  disk seek, and 0 for none; and a block cache of that size, which the
     *  wrapper owns, 0 leaving LevelDB's own 8 MiB. ForCache sizes the write
     *  buffer and the block cache from the memory given to the database.
     *  Compression is none whatever the build machine has, so any build
     *  reads what any other wrote. With obfuscate, a new database draws a
     *  random 8-byte key and masks every value with it, as Bitcoin Core does
     *  for its chainstate, and a database that holds data but no key is
     *  refused. A database with a key is read with it either way. */
    struct Options {
        bool create_if_missing{true};
        bool error_if_exists{false};
        bool paranoid_checks{true};
        size_t write_buffer_size{4u << 20};
        int max_open_files{1000};
        size_t max_file_size{32u << 20};
        int bloom_bits_per_key{10};
        size_t block_cache_size{8u << 20};
        bool obfuscate{false};

        /** The defaults, with cache_bytes of memory split as Bitcoin Core
         *  splits it: half to the block cache, and a quarter to the write
         *  buffer, of which LevelDB may hold two at once. */
        static Options ForCache(size_t cache_bytes) noexcept;
    };

    /** Open or create the database at path. Throws DBError when it cannot,
     *  and when its obfuscation key is malformed or, with obfuscate, absent
     *  from a database that holds data. */
    explicit DBWrapper(const std::string& path, const Options& options);
    /** Open with the default Options. Defined out of line: Options{} is not
     *  nameable inside the class, whose defaults are not ready before the
     *  enclosing class is complete. */
    explicit DBWrapper(const std::string& path);

    ~DBWrapper();
    DBWrapper(const DBWrapper&) = delete;
    DBWrapper& operator=(const DBWrapper&) = delete;

    /** Read key into value. False when the key is absent, and value is
     *  untouched then; DBError when the read fails, the data on disk is
     *  corrupt, or the table holding the key is gone — value untouched then
     *  too. A coin that could not be read is a failure, not an absent one. */
    bool Read(std::string_view key, std::string& value) const;
    /** Write one key, on its own and atomically. Throws DBError on failure. */
    void Write(std::string_view key, std::string_view value);
    /** Erase one key, on its own and atomically. Throws DBError on failure. */
    void Erase(std::string_view key);
    /** Apply a batch of writes to this database, together or not at all.
     *  Throws DBError on failure; the batch keeps its writes either way. With
     *  sync the write is flushed through to stable storage first, as the
     *  block index needs and the coins do not. Throws std::logic_error for a
     *  batch made for a database with another obfuscation key. */
    void WriteBatch(DBBatch& batch, bool sync = false);
    /** An iterator over this database. It is on no key until a Seek. */
    DBIterator MakeIterator() const;
    /** The bytes on disk that the keys from begin up to end, end excluded,
     *  take: LevelDB's estimate from its tables, so roughly, and without
     *  what is still in the write buffer. */
    size_t EstimateSize(std::string_view begin, std::string_view end) const;
    /** The key the values are masked with; all zeros when they are not. */
    const Obfuscation& GetObfuscation() const noexcept { return m_obfuscation; }

private:
    // The block cache and the filter policy, when the Options ask for them,
    // are owned here. They are declared before m_db so that they are destroyed
    // after it: LevelDB uses them until the database is closed, and the filter
    // policy in particular must outlive it.
    std::unique_ptr<leveldb::Cache> m_block_cache;
    std::unique_ptr<const leveldb::FilterPolicy> m_filter_policy;
    std::unique_ptr<leveldb::DB> m_db;
    Obfuscation m_obfuscation;
};

} // namespace flow

#endif // FLOWCOIN_DBWRAPPER_H
