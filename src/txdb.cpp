// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <txdb.h>

#include <serialize.h>
#include <streams.h>

#include <iterator>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace flow {

namespace {

// The one-byte keys, and the bounds of the coins' keys, as the wrapper takes
// them.
constexpr char KEY_BYTES[] = {DB_COIN, DB_COIN + 1, DB_BEST_BLOCK, DB_HEAD_BLOCKS};
constexpr std::string_view COINS_BEGIN{&KEY_BYTES[0], 1};
constexpr std::string_view COINS_END{&KEY_BYTES[1], 1};
constexpr std::string_view BEST_BLOCK{&KEY_BYTES[2], 1};
constexpr std::string_view HEAD_BLOCKS{&KEY_BYTES[3], 1};

std::string_view AsChars(std::span<const uint8_t> bytes) noexcept
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::span<const uint8_t> AsBytes(std::string_view chars) noexcept
{
    return {reinterpret_cast<const uint8_t*>(chars.data()), chars.size()};
}

/** The coins database masks its values, whatever the caller's options say. */
DBWrapper::Options Masked(DBWrapper::Options options) noexcept
{
    options.obfuscate = true;
    return options;
}

/** The key of the coin at outpoint, written into key from empty. */
void CoinKey(std::vector<uint8_t>& key, const OutPoint& outpoint)
{
    key.clear();
    VectorWriter{key} << DB_COIN << outpoint.txid << VARINT(outpoint.index);
}

/** Read a T that takes up all of bytes; DBError if it does not parse, as a
 *  record that cannot be read is a failure of the database. */
template <typename T>
T Parse(std::string_view bytes, std::string_view what)
{
    try {
        SpanReader reader{AsBytes(bytes)};
        T value{};
        reader >> value;
        if (!reader.empty()) throw DeserializeError{"bytes left over"};
        return value;
    } catch (const DeserializeError& e) {
        throw DBError{"coins database: " + std::string{what} + " does not parse: " + e.what()};
    }
}

} // namespace

// CoinsViewDBCursor

CoinsViewDBCursor::CoinsViewDBCursor(DBIterator iter) : m_iter{std::move(iter)}
{
    m_iter.Seek(COINS_BEGIN);
}

bool CoinsViewDBCursor::Valid() const
{
    return m_iter.Valid() && m_iter.Key().starts_with(COINS_BEGIN);
}

void CoinsViewDBCursor::Next() { m_iter.Next(); }

OutPoint CoinsViewDBCursor::Key() const
{
    const std::string_view key = m_iter.Key();
    try {
        SpanReader reader{AsBytes(key)};
        uint8_t prefix{0};
        OutPoint outpoint;
        reader >> prefix >> outpoint.txid >> VARINT(outpoint.index);
        if (!reader.empty()) throw DeserializeError{"bytes left over"};
        return outpoint;
    } catch (const DeserializeError& e) {
        throw DBError{std::string{"coins database: a coin's key does not parse: "} + e.what()};
    }
}

Coin CoinsViewDBCursor::Value() const { return Parse<Coin>(m_iter.Value(), "a coin"); }

// CoinsViewDB

CoinsViewDB::CoinsViewDB(const std::string& path, const DBWrapper::Options& db_options, Options options)
    : m_db{path, Masked(db_options)}, m_options{std::move(options)}
{
}

std::optional<Coin> CoinsViewDB::GetCoin(const OutPoint& outpoint) const
{
    std::vector<uint8_t> key;
    CoinKey(key, outpoint);
    std::string value;
    if (!m_db.Read(AsChars(key), value)) return std::nullopt;
    return Parse<Coin>(value, "a coin");
}

bool CoinsViewDB::HaveCoin(const OutPoint& outpoint) const { return GetCoin(outpoint).has_value(); }

uint256 CoinsViewDB::GetBestBlock() const
{
    std::string value;
    if (!m_db.Read(BEST_BLOCK, value)) return {};
    return Parse<uint256>(value, "the best block");
}

std::vector<uint256> CoinsViewDB::GetHeadBlocks() const
{
    std::string value;
    if (!m_db.Read(HEAD_BLOCKS, value)) return {};
    auto heads = Parse<std::vector<uint256>>(value, "the head blocks");
    if (heads.size() != 2) throw DBError{"coins database: the head blocks are not two"};
    return heads;
}

void CoinsViewDB::BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase)
{
    uint256 old_tip = GetBestBlock();
    if (old_tip.IsNull()) {
        // A flush cut short leaves the coins of two blocks mixed, which only
        // a flush to the same block, once the blocks in between are replayed,
        // can put right; the block it moved from stays the one to replay from.
        const std::vector<uint256> heads = GetHeadBlocks();
        if (!heads.empty()) {
            if (heads[0] != best_block) {
                throw std::logic_error{"BatchWrite: a flush to another block was cut short"};
            }
            old_tip = heads[1];
        }
    }
    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << std::vector<uint256>{best_block, old_tip};
    DBBatch batch{m_db};
    batch.Erase(BEST_BLOCK);
    batch.Write(HEAD_BLOCKS, AsChars(bytes));
    std::vector<uint8_t> key;
    for (auto it = coins.begin(); it != coins.end(); it = erase ? coins.erase(it) : std::next(it)) {
        if (!it->second.IsDirty()) continue;
        CoinKey(key, it->first);
        if (it->second.coin.IsSpent()) {
            batch.Erase(AsChars(key));
        } else {
            bytes.clear();
            VectorWriter{bytes} << it->second.coin;
            batch.Write(AsChars(key), AsChars(bytes));
        }
        if (batch.Size() > m_options.batch_write_bytes) {
            m_db.WriteBatch(batch);
            batch.Clear();
            if (m_options.after_partial_write) m_options.after_partial_write();
        }
    }
    bytes.clear();
    VectorWriter{bytes} << best_block;
    batch.Erase(HEAD_BLOCKS);
    batch.Write(BEST_BLOCK, AsChars(bytes));
    m_db.WriteBatch(batch);
}

size_t CoinsViewDB::EstimateSize() const { return m_db.EstimateSize(COINS_BEGIN, COINS_END); }

CoinsViewDBCursor CoinsViewDB::Cursor() const { return CoinsViewDBCursor{m_db.MakeIterator()}; }

} // namespace flow
