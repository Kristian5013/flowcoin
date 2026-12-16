// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The dbwrapper (doc/SPEC.md, section 4): the FlowCoin face over the vendored
// LevelDB. It owns the database, a batch of writes and an iterator, and turns
// LevelDB's Status and Slice into the bool and string_view the chainstate
// works with.

#include <dbwrapper.h>

#include <cassert>
#include <utility>

namespace flow {
namespace {

leveldb::Slice ToSlice(std::string_view view)
{
    return leveldb::Slice(view.data(), view.size());
}

} // namespace

// DBBatch

DBBatch::DBBatch(std::unique_ptr<leveldb::WriteBatch> batch, leveldb::DB* db) noexcept
    : m_batch{std::move(batch)}, m_db{db}
{
}

DBBatch::~DBBatch() = default;
DBBatch::DBBatch(DBBatch&&) noexcept = default;
DBBatch& DBBatch::operator=(DBBatch&&) noexcept = default;

void DBBatch::Write(std::string_view key, std::string_view value)
{
    assert(m_batch);
    m_batch->Put(ToSlice(key), ToSlice(value));
    m_queued = true;
}

void DBBatch::Erase(std::string_view key)
{
    assert(m_batch);
    m_batch->Delete(ToSlice(key));
    m_queued = true;
}

bool DBBatch::Flush()
{
    if (!m_batch || !m_db) return false;
    const leveldb::WriteOptions options;
    return m_db->Write(options, m_batch.get()).ok();
}

// DBIterator

DBIterator::DBIterator(std::unique_ptr<leveldb::Iterator> iter) noexcept : m_iter{std::move(iter)}
{
}

DBIterator::~DBIterator() = default;
DBIterator::DBIterator(DBIterator&&) noexcept = default;
DBIterator& DBIterator::operator=(DBIterator&&) noexcept = default;

void DBIterator::SeekToFirst()
{
    if (m_iter) m_iter->SeekToFirst();
}

void DBIterator::SeekToLast()
{
    if (m_iter) m_iter->SeekToLast();
}

void DBIterator::Seek(std::string_view key)
{
    if (m_iter) m_iter->Seek(ToSlice(key));
}

void DBIterator::Next()
{
    if (m_iter) m_iter->Next();
}

void DBIterator::Prev()
{
    if (m_iter) m_iter->Prev();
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
    return {value.data(), value.size()};
}

// DBWrapper

DBWrapper::~DBWrapper() = default;
DBWrapper::DBWrapper(DBWrapper&&) noexcept = default;
DBWrapper& DBWrapper::operator=(DBWrapper&&) noexcept = default;

bool DBWrapper::Open(const std::string& path, const Options& options)
{
    Close();
    leveldb::Options loptions;
    loptions.create_if_missing = options.create_if_missing;
    loptions.error_if_exists = options.error_if_exists;
    loptions.paranoid_checks = options.paranoid_checks;
    loptions.write_buffer_size = options.write_buffer_size;
    loptions.max_open_files = options.max_open_files;
    leveldb::DB* opened = nullptr;
    const leveldb::Status status = leveldb::DB::Open(loptions, path, &opened);
    if (!status.ok()) return false;
    m_db.reset(opened);
    return true;
}

void DBWrapper::Close()
{
    m_db.reset();
}

bool DBWrapper::Read(std::string_view key, std::string& value) const
{
    if (!m_db) return false;
    const leveldb::ReadOptions options;
    return m_db->Get(options, ToSlice(key), &value).ok();
}

bool DBWrapper::Write(std::string_view key, std::string_view value)
{
    if (!m_db) return false;
    const leveldb::WriteOptions options;
    return m_db->Put(options, ToSlice(key), ToSlice(value)).ok();
}

bool DBWrapper::Erase(std::string_view key)
{
    if (!m_db) return false;
    const leveldb::WriteOptions options;
    return m_db->Delete(options, ToSlice(key)).ok();
}

DBBatch DBWrapper::MakeBatch()
{
    return DBBatch{std::make_unique<leveldb::WriteBatch>(), m_db.get()};
}

DBIterator DBWrapper::MakeIterator()
{
    if (!m_db) return DBIterator{};
    const leveldb::ReadOptions options;
    return DBIterator{std::unique_ptr<leveldb::Iterator>(m_db->NewIterator(options))};
}

} // namespace flow
