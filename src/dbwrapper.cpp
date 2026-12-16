// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The dbwrapper (doc/SPEC.md, section 4): the FlowCoin face over the vendored
// LevelDB. It owns the database and turns LevelDB's Status and Slice into the
// bool, string_view and DBError the chainstate works with.

#include <dbwrapper.h>

#include <random.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <span>
#include <utility>

namespace flow {
namespace {

// The record of the obfuscation key, as Bitcoin Core writes it: under the
// string "\0obfuscate_key" with its length before it, the 8 bytes with
// theirs. The record itself is not masked.
constexpr std::string_view OBFUSCATION_KEY_KEY{"\x0e\x00obfuscate_key", 15};
constexpr char OBFUSCATION_KEY_LENGTH{Obfuscation::KEY_SIZE};

leveldb::Slice ToSlice(std::string_view view)
{
    return leveldb::Slice(view.data(), view.size());
}

std::span<uint8_t> AsBytes(std::string& string) noexcept
{
    return {reinterpret_cast<uint8_t*>(string.data()), string.size()};
}

// A status that is not ok is a failure of the database, not an absent key:
// the chainstate stops on it instead of carrying on.
void RaiseOnFailure(const leveldb::Status& status)
{
    if (!status.ok()) throw DBError{status.ToString()};
}

} // namespace

// DBBatch

DBBatch::DBBatch(const DBWrapper& db) : m_obfuscation{db.GetObfuscation()}
{
}

DBBatch::~DBBatch() = default;
DBBatch::DBBatch(DBBatch&&) noexcept = default;
DBBatch& DBBatch::operator=(DBBatch&&) noexcept = default;

void DBBatch::Write(std::string_view key, std::string_view value)
{
    assert(m_batch);
    if (m_obfuscation) {
        m_masked.assign(value);
        m_obfuscation(AsBytes(m_masked));
        m_batch->Put(ToSlice(key), ToSlice(m_masked));
    } else {
        m_batch->Put(ToSlice(key), ToSlice(value));
    }
    m_queued = true;
}

void DBBatch::Erase(std::string_view key)
{
    assert(m_batch);
    m_batch->Delete(ToSlice(key));
    m_queued = true;
}

void DBBatch::Clear()
{
    assert(m_batch);
    m_batch->Clear();
    m_queued = false;
}

size_t DBBatch::Size() const
{
    return m_batch ? m_batch->ApproximateSize() : 0;
}

// DBIterator

DBIterator::DBIterator(std::unique_ptr<leveldb::Iterator> iter, const Obfuscation& obfuscation) noexcept
    : m_iter{std::move(iter)}, m_obfuscation{obfuscation}
{
}

DBIterator::~DBIterator() = default;
DBIterator::DBIterator(DBIterator&&) noexcept = default;
DBIterator& DBIterator::operator=(DBIterator&&) noexcept = default;

void DBIterator::SeekToFirst()
{
    if (m_iter) {
        m_iter->SeekToFirst();
        RaiseOnFailure(m_iter->status());
    }
}

void DBIterator::SeekToLast()
{
    if (m_iter) {
        m_iter->SeekToLast();
        RaiseOnFailure(m_iter->status());
    }
}

void DBIterator::Seek(std::string_view key)
{
    if (m_iter) {
        m_iter->Seek(ToSlice(key));
        RaiseOnFailure(m_iter->status());
    }
}

void DBIterator::Next()
{
    if (m_iter) {
        m_iter->Next();
        RaiseOnFailure(m_iter->status());
    }
}

void DBIterator::Prev()
{
    if (m_iter) {
        m_iter->Prev();
        RaiseOnFailure(m_iter->status());
    }
}

bool DBIterator::Valid() const
{
    return m_iter != nullptr && m_iter->Valid();
}

std::string_view DBIterator::Key() const
{
    if (!Valid()) return {};
    const leveldb::Slice key = m_iter->key();
    return {key.data(), key.size()};
}

std::string_view DBIterator::Value() const
{
    if (!Valid()) return {};
    const leveldb::Slice value = m_iter->value();
    if (!m_obfuscation) return {value.data(), value.size()};
    m_value.assign(value.data(), value.size());
    m_obfuscation(AsBytes(m_value));
    return m_value;
}

// DBWrapper

DBWrapper::Options DBWrapper::Options::ForCache(size_t cache_bytes) noexcept
{
    Options options;
    options.block_cache_size = cache_bytes / 2;
    options.write_buffer_size = cache_bytes / 4;
    return options;
}

DBWrapper::DBWrapper(const std::string& path, const Options& options)
{
    if (options.block_cache_size > 0) {
        m_block_cache.reset(leveldb::NewLRUCache(options.block_cache_size));
    }
    if (options.bloom_bits_per_key > 0) {
        m_filter_policy.reset(leveldb::NewBloomFilterPolicy(options.bloom_bits_per_key));
    }
    leveldb::Options loptions;
    loptions.create_if_missing = options.create_if_missing;
    loptions.error_if_exists = options.error_if_exists;
    loptions.paranoid_checks = options.paranoid_checks;
    loptions.write_buffer_size = options.write_buffer_size;
    loptions.max_open_files = options.max_open_files;
    loptions.max_file_size = options.max_file_size;
    loptions.block_cache = m_block_cache.get();
    loptions.filter_policy = m_filter_policy.get();
    // No compression, as in Bitcoin Core: a database one build writes is
    // readable by any other, whether or not that build machine has snappy.
    loptions.compression = leveldb::kNoCompression;
    leveldb::DB* opened = nullptr;
    const leveldb::Status status = leveldb::DB::Open(loptions, path, &opened);
    if (!status.ok()) throw DBError{status.ToString()};
    m_db.reset(opened);

    // A database with a key is read with it; an empty one asked to mask its
    // values gets a new one; one asked to that holds data but no key is not
    // one this wrapper made so, and is refused.
    std::string record;
    if (Read(OBFUSCATION_KEY_KEY, record)) {
        if (record.size() != 1 + Obfuscation::KEY_SIZE || record[0] != OBFUSCATION_KEY_LENGTH) {
            throw DBError{"the obfuscation key is malformed"};
        }
        m_obfuscation = Obfuscation{std::span<const uint8_t, Obfuscation::KEY_SIZE>{
            reinterpret_cast<const uint8_t*>(record.data()) + 1, Obfuscation::KEY_SIZE}};
    } else if (options.obfuscate) {
        DBIterator it = MakeIterator();
        it.SeekToFirst();
        if (it.Valid()) throw DBError{"the database holds data but no obfuscation key"};
        std::array<uint8_t, Obfuscation::KEY_SIZE> key;
        GetRandBytes(key);
        record.assign(1, OBFUSCATION_KEY_LENGTH);
        record.append(reinterpret_cast<const char*>(key.data()), key.size());
        Write(OBFUSCATION_KEY_KEY, record);
        m_obfuscation = Obfuscation{key};
    }
}

// Defined out of line: Options{} is not nameable inside the class.
DBWrapper::DBWrapper(const std::string& path) : DBWrapper(path, Options{})
{
}

DBWrapper::~DBWrapper() = default;

bool DBWrapper::Read(std::string_view key, std::string& value) const
{
    leveldb::ReadOptions options;
    // Verify the checksums of the blocks read, as Bitcoin Core does, so that
    // data rotted on disk is a failure and not a coin that changed itself.
    options.verify_checksums = true;
    const leveldb::Status status = m_db->Get(options, ToSlice(key), &value);
    if (status.ok()) {
        m_obfuscation(AsBytes(value));
        return true;
    }
    // A key that was never there is LevelDB's NotFound with no message. A
    // table that is gone, or a block that failed its checksum, carries a
    // message and is a failure: the chainstate must not read either as an
    // absent coin.
    if (status.IsNotFound() && status.ToString() == "NotFound: ") return false;
    throw DBError{status.ToString()};
}

void DBWrapper::Write(std::string_view key, std::string_view value)
{
    const leveldb::WriteOptions options;
    if (!m_obfuscation) {
        RaiseOnFailure(m_db->Put(options, ToSlice(key), ToSlice(value)));
        return;
    }
    std::string masked{value};
    m_obfuscation(AsBytes(masked));
    RaiseOnFailure(m_db->Put(options, ToSlice(key), ToSlice(masked)));
}

void DBWrapper::Erase(std::string_view key)
{
    const leveldb::WriteOptions options;
    RaiseOnFailure(m_db->Delete(options, ToSlice(key)));
}

void DBWrapper::WriteBatch(DBBatch& batch, bool sync)
{
    assert(batch.m_batch);
    if (batch.m_obfuscation != m_obfuscation) {
        throw std::logic_error{"WriteBatch: the batch was made for a database with another obfuscation key"};
    }
    leveldb::WriteOptions options;
    options.sync = sync;
    RaiseOnFailure(m_db->Write(options, batch.m_batch.get()));
}

DBIterator DBWrapper::MakeIterator() const
{
    leveldb::ReadOptions options;
    options.verify_checksums = true;
    return DBIterator{std::unique_ptr<leveldb::Iterator>(m_db->NewIterator(options)), m_obfuscation};
}

size_t DBWrapper::EstimateSize(std::string_view begin, std::string_view end) const
{
    const leveldb::Range range{ToSlice(begin), ToSlice(end)};
    uint64_t size{0};
    m_db->GetApproximateSizes(&range, 1, &size);
    return static_cast<size_t>(size);
}

} // namespace flow
