// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <coins.h>

#include <memusage.h>
#include <random.h>

#include <algorithm>
#include <cassert>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace flow {

SaltedOutpointHasher::SaltedOutpointHasher(bool deterministic) noexcept
{
    if (deterministic) {
        m_k0 = 0x8e819f2607a18de6;
        m_k1 = 0xf4020d2e3983b0eb;
    } else {
        FastRandomContext rng;
        m_k0 = rng.Rand64();
        m_k1 = rng.Rand64();
    }
}

// CoinsView

std::optional<Coin> CoinsView::GetCoin(const OutPoint&) const { return std::nullopt; }

bool CoinsView::HaveCoin(const OutPoint& outpoint) const { return GetCoin(outpoint).has_value(); }

uint256 CoinsView::GetBestBlock() const { return {}; }

std::vector<uint256> CoinsView::GetHeadBlocks() const { return {}; }

void CoinsView::BatchWrite(CoinsMap&, const uint256&, bool)
{
    throw std::logic_error{"BatchWrite: this view holds no coins"};
}

size_t CoinsView::EstimateSize() const { return 0; }

// CoinsViewBacked

std::optional<Coin> CoinsViewBacked::GetCoin(const OutPoint& outpoint) const { return m_base->GetCoin(outpoint); }

bool CoinsViewBacked::HaveCoin(const OutPoint& outpoint) const { return m_base->HaveCoin(outpoint); }

uint256 CoinsViewBacked::GetBestBlock() const { return m_base->GetBestBlock(); }

std::vector<uint256> CoinsViewBacked::GetHeadBlocks() const { return m_base->GetHeadBlocks(); }

void CoinsViewBacked::BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase)
{
    m_base->BatchWrite(coins, best_block, erase);
}

size_t CoinsViewBacked::EstimateSize() const { return m_base->EstimateSize(); }

// CoinsViewCache

CoinsViewCache::CoinsViewCache(CoinsView* base, bool deterministic)
    : CoinsViewBacked{base}, m_coins{0, SaltedOutpointHasher{deterministic}}
{
}

CoinsMap::iterator CoinsViewCache::FetchCoin(const OutPoint& outpoint) const
{
    if (const auto it = m_coins.find(outpoint); it != m_coins.end()) return it;
    // Ask the view beneath before inserting, so that a database failure
    // leaves no entry behind to be taken for a spent coin.
    std::optional<Coin> coin = m_base->GetCoin(outpoint);
    if (!coin) return m_coins.end();
    assert(!coin->IsSpent());
    return m_coins.emplace(outpoint, CoinsCacheEntry{std::move(*coin), 0}).first;
}

std::optional<Coin> CoinsViewCache::GetCoin(const OutPoint& outpoint) const
{
    const auto it = FetchCoin(outpoint);
    if (it == m_coins.end() || it->second.coin.IsSpent()) return std::nullopt;
    return it->second.coin;
}

bool CoinsViewCache::HaveCoin(const OutPoint& outpoint) const
{
    const auto it = FetchCoin(outpoint);
    return it != m_coins.end() && !it->second.coin.IsSpent();
}

bool CoinsViewCache::HaveCoinInCache(const OutPoint& outpoint) const
{
    const auto it = m_coins.find(outpoint);
    return it != m_coins.end() && !it->second.coin.IsSpent();
}

const Coin& CoinsViewCache::AccessCoin(const OutPoint& outpoint) const
{
    static const Coin SPENT;
    const auto it = FetchCoin(outpoint);
    return it == m_coins.end() ? SPENT : it->second.coin;
}

uint256 CoinsViewCache::GetBestBlock() const
{
    if (m_best_block.IsNull()) m_best_block = m_base->GetBestBlock();
    return m_best_block;
}

void CoinsViewCache::AddCoin(const OutPoint& outpoint, Coin&& coin, bool possible_overwrite)
{
    assert(!coin.IsSpent());
    const auto [it, inserted] = m_coins.try_emplace(outpoint);
    if (!inserted && !it->second.coin.IsSpent() && !possible_overwrite) {
        throw std::logic_error{"AddCoin: the outpoint holds an unspent coin"};
    }
    // A spent entry that is DIRTY has not passed its spend down yet, so the
    // view beneath may still hold the old coin unspent: the new coin cannot
    // be FRESH, or spending it would drop that spend. A spent coin comes
    // back this way when a reorganization disconnects the block that spent
    // it. Otherwise the new coin is FRESH, as outpoints are unique and nothing
    // beneath holds it, unless the caller says it may overwrite a coin: then
    // the view beneath may hold one, and the new coin is never FRESH, as in
    // Bitcoin Core.
    const bool fresh = !possible_overwrite && !it->second.IsDirty();
    it->second.coin = std::move(coin);
    it->second.flags |= CoinsCacheEntry::DIRTY | (fresh ? CoinsCacheEntry::FRESH : 0);
}

bool CoinsViewCache::SpendCoin(const OutPoint& outpoint, Coin* moved_out)
{
    const auto it = FetchCoin(outpoint);
    if (it == m_coins.end() || it->second.coin.IsSpent()) return false;
    if (moved_out) *moved_out = std::move(it->second.coin);
    if (it->second.IsFresh()) {
        // Nothing beneath holds the coin, so the spend need not be written.
        m_coins.erase(it);
    } else {
        it->second.coin.Clear();
        it->second.flags |= CoinsCacheEntry::DIRTY;
    }
    return true;
}

void CoinsViewCache::BatchWrite(CoinsMap& coins, const uint256& best_block, bool erase)
{
    for (auto it = coins.begin(); it != coins.end(); it = erase ? coins.erase(it) : std::next(it)) {
        const CoinsCacheEntry& child = it->second;
        if (!child.IsDirty()) continue;
        const auto ours = m_coins.find(it->first);
        if (ours == m_coins.end()) {
            // Created and spent in the child: nothing here or beneath knew of it.
            if (child.IsFresh() && child.coin.IsSpent()) continue;
            // FRESH carries over, as nothing beneath the child has the coin
            // and this cache had no entry. A coin that is not FRESH may have
            // just been flushed from here and still be held beneath.
            const uint8_t flags = CoinsCacheEntry::DIRTY | (child.IsFresh() ? CoinsCacheEntry::FRESH : 0);
            m_coins.emplace(it->first, CoinsCacheEntry{child.coin, flags});
            continue;
        }
        if (child.IsFresh() && !ours->second.coin.IsSpent()) {
            // The child claimed that no view beneath it had the coin.
            throw std::logic_error{"BatchWrite: a FRESH coin is unspent in the parent"};
        }
        if (ours->second.IsFresh() && child.coin.IsSpent()) {
            // Nothing beneath this cache has the coin: forget it.
            m_coins.erase(ours);
        } else {
            // Not FRESH even if the child's is: a spend of the old coin may
            // still have to be written beneath, and FRESH would lose it.
            ours->second.coin = child.coin;
            ours->second.flags |= CoinsCacheEntry::DIRTY;
        }
    }
    m_best_block = best_block;
}

void CoinsViewCache::Flush()
{
    m_base->BatchWrite(m_coins, GetBestBlock(), true);
    if (!m_coins.empty()) throw std::logic_error{"Flush: the view beneath left entries behind"};
    // A fresh map gives back the bucket array, which clear() would keep.
    CoinsMap empty{0, m_coins.hash_function()};
    m_coins.swap(empty);
}

void CoinsViewCache::Sync()
{
    m_base->BatchWrite(m_coins, GetBestBlock(), false);
    for (auto it = m_coins.begin(); it != m_coins.end();) {
        if (it->second.coin.IsSpent()) {
            it = m_coins.erase(it);
        } else {
            it->second.flags = 0;
            ++it;
        }
    }
}

void CoinsViewCache::Uncache(const OutPoint& outpoint)
{
    const auto it = m_coins.find(outpoint);
    if (it != m_coins.end() && it->second.flags == 0) m_coins.erase(it);
}

size_t CoinsViewCache::DynamicMemoryUsage() const noexcept { return memusage::DynamicUsage(m_coins); }

bool CoinsViewCache::HaveInputs(const Transaction& tx) const
{
    if (tx.IsCoinbase()) return true;
    return std::ranges::all_of(tx.inputs, [&](const TxIn& input) { return HaveCoin(input.prevout); });
}

void AddCoins(CoinsViewCache& cache, const Transaction& tx, uint32_t height, bool check_for_overwrite)
{
    const bool coinbase = tx.IsCoinbase();
    for (size_t i = 0; i < tx.outputs.size(); ++i) {
        const OutPoint outpoint{tx.GetTxid(), static_cast<uint32_t>(i)};
        const bool overwrite = check_for_overwrite && cache.HaveCoin(outpoint);
        cache.AddCoin(outpoint, Coin{tx.outputs[i], height, coinbase}, overwrite);
    }
}

void UpdateCoins(CoinsViewCache& cache, const Transaction& tx, TxUndo& undo, uint32_t height)
{
    if (!tx.IsCoinbase()) {
        undo.prevouts.reserve(undo.prevouts.size() + tx.inputs.size());
        for (const TxIn& input : tx.inputs) {
            Coin& spent = undo.prevouts.emplace_back();
            if (!cache.SpendCoin(input.prevout, &spent)) {
                undo.prevouts.pop_back();
                throw std::logic_error{"UpdateCoins: an input is not an unspent coin"};
            }
        }
    }
    AddCoins(cache, tx, height);
}

} // namespace flow
