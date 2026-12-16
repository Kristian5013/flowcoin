// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The coins database (doc/SPEC.md, section 4), after Bitcoin Core's txdb:
// the UTXO set in LevelDB, the view at the bottom of the stack of caches.

#ifndef FLOWCOIN_TXDB_H
#define FLOWCOIN_TXDB_H

#include <coins.h>
#include <dbwrapper.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace flow {

/** The coins database's records, by their first key byte, as in Bitcoin
 *  Core: a coin under 'C', the txid and the index as a varint, holding the
 *  coin as coin.h serializes it; under 'B', the block whose UTXO set the
 *  database holds; and under 'H', while a flush is under way or after one
 *  was cut short, the block it moves to and the block it moves from. The
 *  values are masked with the database's own obfuscation key. */
inline constexpr uint8_t DB_COIN{'C'};
inline constexpr uint8_t DB_BEST_BLOCK{'B'};
inline constexpr uint8_t DB_HEAD_BLOCKS{'H'};

/** The coins of a CoinsViewDB in key order, after Bitcoin Core's
 *  CCoinsViewDBCursor. It borrows the database: it must be destroyed before
 *  the CoinsViewDB. Key and Value throw DBError for a record that does not
 *  parse. */
class CoinsViewDBCursor
{
public:
    /** Whether the cursor is on a coin. */
    bool Valid() const;
    void Next();
    OutPoint Key() const;
    Coin Value() const;

private:
    friend class CoinsViewDB;
    explicit CoinsViewDBCursor(DBIterator iter);
    DBIterator m_iter;
};

/**
 * The UTXO set in LevelDB. A flush writes the dirty coins of a cache in
 * batches of about batch_write_bytes, so that a flush of millions of coins
 * is not one write held in memory. Batches are atomic only one at a time,
 * so the first marks the database as moving between two blocks, under 'H',
 * and the last marks it as at the new block again, under 'B'. A flush cut
 * short, by a crash or a failed write, leaves the mark behind and the coins
 * of the two blocks mixed; the next flush must then be to the same block,
 * and keeps the block the first one moved from. Bringing such a database
 * to a block by replaying the blocks in between is ReplayBlocks, which comes
 * with the connecting of blocks.
 */
class CoinsViewDB final : public CoinsView
{
public:
    struct Options {
        /** A flush is written in batches of about this many bytes; 16 MiB,
         *  Bitcoin Core's default. */
        size_t batch_write_bytes{16u << 20};
        /** For tests: called after each batch of a flush but the last, so
         *  that a test can cut the flush short by throwing. */
        std::function<void()> after_partial_write;
    };

    /** Open or create the database at path, with obfuscate on whatever
     *  db_options say. Throws DBError when it cannot. */
    CoinsViewDB(const std::string& path, const DBWrapper::Options& db_options, Options options);

    /** The coin at outpoint. Throws DBError when the read fails or the
     *  record does not parse: a coin that cannot be read is not absent. */
    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override;
    bool HaveCoin(const OutPoint& outpoint) const override;
    /** The block whose UTXO set the database holds; null for a new database
     *  and while a flush is under way or was cut short. */
    uint256 GetBestBlock() const override;
    /** While a flush is under way or was cut short, the block it moves to
     *  and the block it moves from (null for a new database); empty otherwise. */
    std::vector<uint256> GetHeadBlocks() const override;
    /** Write the dirty entries of coins and make best_block the best block,
     *  in batches as the class comment tells. Throws std::logic_error if a
     *  flush to another block was cut short, and DBError if a write fails. */
    void BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase) override;
    /** The bytes the coins take on disk, roughly. */
    size_t EstimateSize() const override;

    /** A cursor at the first coin. */
    CoinsViewDBCursor Cursor() const;

private:
    DBWrapper m_db;
    Options m_options;
};

} // namespace flow

#endif // FLOWCOIN_TXDB_H
