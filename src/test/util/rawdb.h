// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The records of a LevelDB database as they lie on disk, read and written
// past the dbwrapper and its obfuscation, for tests of the bytes it stores.

#ifndef FLOWCOIN_TEST_UTIL_RAWDB_H
#define FLOWCOIN_TEST_UTIL_RAWDB_H

#include <leveldb/db.h>
#include <leveldb/iterator.h>
#include <leveldb/options.h>
#include <leveldb/slice.h>
#include <leveldb/status.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace flow::test {

/** The key of the obfuscation key's record, as Bitcoin Core writes it. */
inline const std::string OBFUSCATION_KEY_RECORD{"\x0e\x00obfuscate_key", 15};

inline std::unique_ptr<leveldb::DB> OpenRaw(const std::string& path, bool create)
{
    leveldb::Options options;
    options.create_if_missing = create;
    leveldb::DB* opened = nullptr;
    const leveldb::Status status = leveldb::DB::Open(options, path, &opened);
    if (!status.ok()) throw std::runtime_error{status.ToString()};
    return std::unique_ptr<leveldb::DB>{opened};
}

/** Every record of the database at path, as LevelDB holds it. */
inline std::map<std::string, std::string> RawRecords(const std::string& path)
{
    const std::unique_ptr<leveldb::DB> db = OpenRaw(path, /*create=*/false);
    std::map<std::string, std::string> records;
    const std::unique_ptr<leveldb::Iterator> it{db->NewIterator(leveldb::ReadOptions{})};
    for (it->SeekToFirst(); it->Valid(); it->Next()) records.emplace(it->key().ToString(), it->value().ToString());
    return records;
}

/** Write value under key in the database at path, made if need be, as
 *  LevelDB is to hold it. */
inline void RawWrite(const std::string& path, std::string_view key, std::string_view value)
{
    const std::unique_ptr<leveldb::DB> db = OpenRaw(path, /*create=*/true);
    const leveldb::Status status =
        db->Put(leveldb::WriteOptions{}, leveldb::Slice{key.data(), key.size()}, {value.data(), value.size()});
    if (!status.ok()) throw std::runtime_error{status.ToString()};
}

/** data with byte i XORed with key[i % 8]: the masking, byte by byte, that
 *  the tests hold the Obfuscation class to. */
inline std::string Masked(std::string data, std::span<const uint8_t> key)
{
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<char>(static_cast<uint8_t>(data[i]) ^ key[i % 8]);
    return data;
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_RAWDB_H
