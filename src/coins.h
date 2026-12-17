// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Views of the UTXO set (doc/SPEC.md, section 4), after Bitcoin Core's
// coins.h: a CoinsView answers what coin an outpoint holds; a CoinsViewCache
// keeps the coins it has read or changed in memory, over another view, and
// writes its changes down to it when flushed. The database at the bottom is
// CoinsViewDB (txdb.h).

#ifndef FLOWCOIN_COINS_H
#define FLOWCOIN_COINS_H

#include <crypto/siphash.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <uint256.h>
#include <undo.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

namespace flow {

/** Hashes outpoints with SipHash-2-4 under a key drawn at random for each
 *  map, so that nobody can grind outpoints into one bucket (doc/SPEC.md,
 *  section 2.8). Deterministic, the key is fixed, for tests. */
class SaltedOutpointHasher
{
public:
    explicit SaltedOutpointHasher(bool deterministic = false) noexcept;

    size_t operator()(const OutPoint& outpoint) const noexcept
    {
        return static_cast<size_t>(crypto::SipHashUint256Extra(m_k0, m_k1, outpoint.txid.ToUint256(), outpoint.index));
    }

private:
    uint64_t m_k0;
    uint64_t m_k1;
};

/** A coin in a cache, and how it stands against the view beneath. */
struct CoinsCacheEntry {
    enum Flags : uint8_t {
        /** The coin may differ from the view beneath: a flush must write it. */
        DIRTY = 1 << 0,
        /** The view beneath has no unspent coin here, so spending this one
         *  can simply forget it. Only for a coin created in this cache. */
        FRESH = 1 << 1,
    };

    Coin coin;
    uint8_t flags{0};

    bool IsDirty() const noexcept { return flags & DIRTY; }
    bool IsFresh() const noexcept { return flags & FRESH; }
};

using CoinsMap = std::unordered_map<OutPoint, CoinsCacheEntry, SaltedOutpointHasher>;

/** A view of the UTXO set. This base holds no coins. */
class CoinsView
{
public:
    virtual ~CoinsView() = default;

    /** The unspent coin at outpoint, if there is one. */
    virtual std::optional<Coin> GetCoin(const OutPoint& outpoint) const;
    /** Whether outpoint holds an unspent coin. */
    virtual bool HaveCoin(const OutPoint& outpoint) const;
    /** The block whose UTXO set this view holds; null when there is none. */
    virtual uint256 GetBestBlock() const;
    /** While a flush to the database is under way, or was cut short, the
     *  block it moves to and the block it moves from; empty otherwise. */
    virtual std::vector<uint256> GetHeadBlocks() const;
    /** Write the dirty entries of coins into this view and make best_block
     *  its best block. With erase, coins is left empty; without, its entries
     *  stay as they were. */
    virtual void BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase);
    /** The bytes the view takes on disk, roughly; 0 when it is not on disk. */
    virtual size_t EstimateSize() const;
};

/** A view that passes every question on to another view. */
class CoinsViewBacked : public CoinsView
{
public:
    explicit CoinsViewBacked(CoinsView* base) noexcept : m_base{base} {}

    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override;
    bool HaveCoin(const OutPoint& outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    void BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase) override;
    size_t EstimateSize() const override;

    void SetBackend(CoinsView& base) noexcept { m_base = &base; }

protected:
    CoinsView* m_base;
};

/**
 * The UTXO set in memory over another view, after Bitcoin Core's
 * CCoinsViewCache. A coin is read from the view beneath on first use and
 * kept; adding and spending coins changes only the cache until Flush or
 * Sync writes the changes down. Each entry carries DIRTY when the view
 * beneath may not know of it, and FRESH when the view beneath has no unspent
 * coin there, so that a coin created and spent between two flushes never
 * reaches the database.
 *
 * Outpoints are unique in FlowCoin (the coinbase's locktime is its height,
 * doc/SPEC.md, section 3.6), so a coin is never added over an unspent one,
 * where Bitcoin Core has to allow it for its duplicate coinbases. AddCoin
 * relies on that and does not read the view beneath: a new coin is FRESH.
 * The one exception is a block taken back or replayed over coins that a
 * flush cut short left behind: AddCoin then takes possible_overwrite, as in
 * Bitcoin Core, and does not make the coin FRESH.
 */
class CoinsViewCache : public CoinsViewBacked
{
public:
    explicit CoinsViewCache(CoinsView* base, bool deterministic = false);

    CoinsViewCache(const CoinsViewCache&) = delete;
    CoinsViewCache& operator=(const CoinsViewCache&) = delete;

    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override;
    bool HaveCoin(const OutPoint& outpoint) const override;
    /** The best block set here, or else that of the view beneath. */
    uint256 GetBestBlock() const override;
    void BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase) override;

    void SetBestBlock(const uint256& best_block) noexcept { m_best_block = best_block; }

    /** The coin at outpoint, read into the cache if need be; a spent coin
     *  when there is none. Valid until the cache next changes. */
    const Coin& AccessCoin(const OutPoint& outpoint) const;
    /** Whether the cache holds an unspent coin at outpoint, without reading
     *  the view beneath. */
    bool HaveCoinInCache(const OutPoint& outpoint) const;

    /** Add an unspent coin at outpoint. Outpoints are unique, so no view
     *  beneath may hold one there, and the coin is FRESH unless the cache
     *  holds a spend there that it has not written down. Throws
     *  std::logic_error if the cache holds an unspent coin there; the views
     *  beneath are not read to check. With possible_overwrite, as in Bitcoin
     *  Core, a coin there, here or beneath, is replaced, and the entry is
     *  not made FRESH: DisconnectBlock and AddCoins pass it when a coin is
     *  already there, after a flush cut short. */
    void AddCoin(const OutPoint& outpoint, Coin&& coin, bool possible_overwrite = false);
    /** Spend the coin at outpoint, moving it to moved_out if given. False,
     *  and nothing changes, when there is no unspent coin there. */
    bool SpendCoin(const OutPoint& outpoint, Coin* moved_out = nullptr);

    /** Write every change to the view beneath and empty the cache. */
    void Flush();
    /** Write every change to the view beneath and keep the unspent coins,
     *  now clean, for further use. */
    void Sync();
    /** Forget the coin at outpoint if the cache holds it unchanged. */
    void Uncache(const OutPoint& outpoint);

    /** The entries in the cache, spent ones included. */
    size_t GetCacheSize() const noexcept { return m_coins.size(); }
    /** The heap memory the cache takes, as memusage.h estimates it. */
    size_t DynamicMemoryUsage() const noexcept;

    /** Whether every input of tx spends an unspent coin. True for a coinbase. */
    bool HaveInputs(const Transaction& tx) const;

protected:
    // Protected, as in Bitcoin Core, so that tests can set up entries with
    // the flags they need.
    mutable uint256 m_best_block;
    mutable CoinsMap m_coins;

private:
    /** The entry for outpoint, read from the view beneath if the cache has
     *  none; end() when neither has a coin there. The entry may be spent. */
    CoinsMap::iterator FetchCoin(const OutPoint& outpoint) const;
};

/** Add every output of tx to cache, as coins created at height. Throws
 *  std::logic_error if cache holds an unspent coin at one of its outpoints,
 *  unless check_for_overwrite: then, as in Bitcoin Core, an output whose
 *  outpoint holds an unspent coin, in cache or beneath it, replaces that coin
 *  and is not made FRESH. ReplayBlocks passes it, as it rolls blocks forward
 *  over the coins a flush cut short left behind. */
void AddCoins(CoinsViewCache& cache, const Transaction& tx, uint32_t height, bool check_for_overwrite = false);

/** Apply tx, in a block at height, to cache: spend the coins its inputs
 *  spend, appending them to undo in the order of the inputs, then add its
 *  outputs; a coinbase spends nothing. The inputs must be distinct unspent
 *  coins of cache, as the checks before make sure: if one is not, this
 *  throws std::logic_error, with the inputs before it already spent. */
void UpdateCoins(CoinsViewCache& cache, const Transaction& tx, TxUndo& undo, uint32_t height);

} // namespace flow

#endif // FLOWCOIN_COINS_H
