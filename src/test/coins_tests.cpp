// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// UTXO cache tests (coins.h), after Bitcoin Core's coins_tests: the entry a
// spend, an add and a write into a parent cache leave behind, for every
// state the entries can be in; a transaction's outputs added over coins
// already there; a simulation of stacked caches against a reference map of
// the UTXO set; and what Flush, Sync and Uncache keep.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <coins.h>
#include <consensus/amount.h>
#include <memusage.h>
#include <primitives/coin.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

constexpr uint8_t DIRTY{CoinsCacheEntry::DIRTY};
constexpr uint8_t FRESH{CoinsCacheEntry::FRESH};

/** The UTXO set in a std::map, as the database will hold it: a dirty entry
 *  is written, a spent one erased. It counts the writes, and the FRESH
 *  entries it was given for an outpoint it holds, which a correct cache
 *  never sends. */
class MapCoinsView : public CoinsView
{
public:
    std::map<OutPoint, Coin> coins;
    uint256 best_block;
    size_t writes{0};
    size_t fresh_violations{0};

    std::optional<Coin> GetCoin(const OutPoint& outpoint) const override
    {
        const auto it = coins.find(outpoint);
        if (it == coins.end()) return std::nullopt;
        return it->second;
    }
    uint256 GetBestBlock() const override { return best_block; }

    void BatchWrite(CoinsMap& map, const uint256& best, bool erase) override
    {
        for (auto it = map.begin(); it != map.end(); it = erase ? map.erase(it) : std::next(it)) {
            if (!it->second.IsDirty()) continue;
            if (it->second.IsFresh() && coins.contains(it->first)) ++fresh_violations;
            ++writes;
            if (it->second.coin.IsSpent()) {
                coins.erase(it->first);
            } else {
                coins[it->first] = it->second.coin;
            }
        }
        best_block = best;
    }
};

/** A cache whose entries a test can set and read directly. */
class TestCache : public CoinsViewCache
{
public:
    explicit TestCache(CoinsView* base) : CoinsViewCache{base, /*deterministic=*/true} {}
    CoinsMap& Map() const { return m_coins; }
};

Coin MakeCoin(Amount amount, uint32_t height = 7, bool coinbase = false)
{
    return Coin{TxOut{amount, Program{0, Run(static_cast<uint8_t>(amount), 32)}}, height, coinbase};
}

const OutPoint OUTPOINT{Txid::FromUint256(uint256{std::span<const uint8_t, 32>{Run(0x33, 32)}}), 5};

// The values an entry or the base can hold. SPENT is a spent coin in a cache.
constexpr Amount ABSENT{-1};
constexpr Amount SPENT{0};
constexpr Amount VALUE1{100};
constexpr Amount VALUE2{200};
constexpr Amount VALUE3{300};
constexpr int NO_ENTRY{-1};

/** A cache entry: a value (ABSENT for no entry) and flags. */
struct State {
    Amount value;
    int flags;
    friend bool operator==(const State&, const State&) = default;
};

void SetEntry(CoinsMap& map, const State& state)
{
    if (state.value == ABSENT) return;
    CoinsCacheEntry entry;
    if (state.value != SPENT) entry.coin = MakeCoin(state.value);
    entry.flags = static_cast<uint8_t>(state.flags);
    map.emplace(OUTPOINT, entry);
}

State GetEntry(const CoinsMap& map)
{
    const auto it = map.find(OUTPOINT);
    if (it == map.end()) return {ABSENT, NO_ENTRY};
    return {it->second.coin.IsSpent() ? SPENT : it->second.coin.out.amount, it->second.flags};
}

} // namespace

FLOW_TEST(coins, spend_coin)
{
    // Spend the coin at OUTPOINT in a cache over a base: the return value and
    // the entry left behind. A spent coin cannot be spent again.
    struct Case { Amount base; State before; bool spent; State after; };
    const std::vector<Case> cases = {
        {ABSENT, {ABSENT, NO_ENTRY}, false, {ABSENT, NO_ENTRY}},
        {VALUE1, {ABSENT, NO_ENTRY}, true, {SPENT, DIRTY}},
        {ABSENT, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {VALUE1, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {VALUE1, {VALUE2, 0}, true, {SPENT, DIRTY}},
        {VALUE1, {VALUE2, DIRTY}, true, {SPENT, DIRTY}},
        {ABSENT, {VALUE2, DIRTY | FRESH}, true, {ABSENT, NO_ENTRY}},
    };
    for (const Case& c : cases) {
        MapCoinsView base;
        if (c.base != ABSENT) base.coins[OUTPOINT] = MakeCoin(c.base);
        TestCache cache{&base};
        SetEntry(cache.Map(), c.before);
        Coin moved;
        FLOW_CHECK_EQUAL(cache.SpendCoin(OUTPOINT, &moved), c.spent);
        FLOW_CHECK(GetEntry(cache.Map()) == c.after);
        if (c.spent) {
            const Amount expected = c.before.value == ABSENT ? c.base : c.before.value;
            FLOW_CHECK_EQUAL(moved.out.amount, expected);
        }
    }
}

FLOW_TEST(coins, add_coin)
{
    // Add VALUE3 at OUTPOINT: a new entry is FRESH; over a spend that is not
    // yet written down it is not; over an unspent coin it is refused.
    struct Case { State before; bool throws; State after; };
    const std::vector<Case> cases = {
        {{ABSENT, NO_ENTRY}, false, {VALUE3, DIRTY | FRESH}},
        {{SPENT, DIRTY}, false, {VALUE3, DIRTY}},
        {{VALUE2, 0}, true, {VALUE2, 0}},
        {{VALUE2, DIRTY}, true, {VALUE2, DIRTY}},
        {{VALUE2, DIRTY | FRESH}, true, {VALUE2, DIRTY | FRESH}},
    };
    for (const Case& c : cases) {
        MapCoinsView base;
        TestCache cache{&base};
        SetEntry(cache.Map(), c.before);
        bool threw = false;
        try {
            cache.AddCoin(OUTPOINT, MakeCoin(VALUE3));
        } catch (const std::logic_error&) {
            threw = true;
        }
        FLOW_CHECK_EQUAL(threw, c.throws);
        FLOW_CHECK(GetEntry(cache.Map()) == c.after);
    }
}

FLOW_TEST(coins, batch_write)
{
    // A child cache's entry written into its parent's: what the parent holds
    // after, or a logic_error where the child's FRESH contradicts a coin the
    // parent holds. Entries that are not DIRTY are not written. The child's
    // best block replaces the parent's.
    struct Case { State parent; State child; bool throws; State after; };
    const State none{ABSENT, NO_ENTRY};
    const std::vector<Case> cases = {
        {none, none, false, none},
        {none, {VALUE2, 0}, false, none},
        {none, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {none, {SPENT, DIRTY | FRESH}, false, none},
        {none, {VALUE2, DIRTY}, false, {VALUE2, DIRTY}},
        {none, {VALUE2, DIRTY | FRESH}, false, {VALUE2, DIRTY | FRESH}},

        {{SPENT, DIRTY}, {VALUE2, 0}, false, {SPENT, DIRTY}},
        {{SPENT, DIRTY}, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {{SPENT, DIRTY}, {SPENT, DIRTY | FRESH}, false, {SPENT, DIRTY}},
        {{SPENT, DIRTY}, {VALUE2, DIRTY}, false, {VALUE2, DIRTY}},
        {{SPENT, DIRTY}, {VALUE2, DIRTY | FRESH}, false, {VALUE2, DIRTY}},

        {{VALUE1, 0}, {VALUE2, 0}, false, {VALUE1, 0}},
        {{VALUE1, 0}, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {{VALUE1, 0}, {SPENT, DIRTY | FRESH}, true, {VALUE1, 0}},
        {{VALUE1, 0}, {VALUE2, DIRTY}, false, {VALUE2, DIRTY}},
        {{VALUE1, 0}, {VALUE2, DIRTY | FRESH}, true, {VALUE1, 0}},

        {{VALUE1, DIRTY}, {SPENT, DIRTY}, false, {SPENT, DIRTY}},
        {{VALUE1, DIRTY}, {SPENT, DIRTY | FRESH}, true, {VALUE1, DIRTY}},
        {{VALUE1, DIRTY}, {VALUE2, DIRTY}, false, {VALUE2, DIRTY}},
        {{VALUE1, DIRTY}, {VALUE2, DIRTY | FRESH}, true, {VALUE1, DIRTY}},

        {{VALUE1, DIRTY | FRESH}, {SPENT, DIRTY}, false, none},
        {{VALUE1, DIRTY | FRESH}, {SPENT, DIRTY | FRESH}, true, {VALUE1, DIRTY | FRESH}},
        {{VALUE1, DIRTY | FRESH}, {VALUE2, DIRTY}, false, {VALUE2, DIRTY | FRESH}},
        {{VALUE1, DIRTY | FRESH}, {VALUE2, DIRTY | FRESH}, true, {VALUE1, DIRTY | FRESH}},
    };
    const uint256 best{std::span<const uint8_t, 32>{Run(0x77, 32)}};
    for (const Case& c : cases) {
        MapCoinsView base;
        TestCache parent{&base};
        parent.SetBestBlock(uint256{std::span<const uint8_t, 32>{Run(0x78, 32)}});
        SetEntry(parent.Map(), c.parent);
        CoinsMap child{0, SaltedOutpointHasher{true}};
        SetEntry(child, c.child);
        bool threw = false;
        try {
            parent.BatchWrite(child, best, /*erase=*/true);
        } catch (const std::logic_error&) {
            threw = true;
        }
        FLOW_CHECK_EQUAL(threw, c.throws);
        FLOW_CHECK(GetEntry(parent.Map()) == c.after);
        if (!c.throws) FLOW_CHECK(child.empty() && parent.GetBestBlock() == best);
    }
}

FLOW_TEST(coins, fresh_coins_never_reach_the_base)
{
    // A coin added and spent between two flushes is never written; a coin
    // that came from the base is written as a spend.
    MapCoinsView base;
    const OutPoint old{OUTPOINT.txid, 1};
    base.coins[old] = MakeCoin(VALUE1);
    TestCache cache{&base};
    cache.AddCoin(OUTPOINT, MakeCoin(VALUE2));
    FLOW_CHECK(cache.SpendCoin(OUTPOINT));
    FLOW_CHECK(cache.SpendCoin(old));
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 1u);
    cache.SetBestBlock(uint256{std::span<const uint8_t, 32>{Run(1, 32)}});
    cache.Flush();
    FLOW_CHECK_EQUAL(base.writes, 1u);
    FLOW_CHECK(base.coins.empty());
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 0u);
}

FLOW_TEST(coins, flush_sync_and_uncache)
{
    MapCoinsView base;
    const OutPoint a{OUTPOINT.txid, 1}, b{OUTPOINT.txid, 2}, c{OUTPOINT.txid, 3};
    base.coins[a] = MakeCoin(VALUE1);
    base.best_block = uint256{std::span<const uint8_t, 32>{Run(2, 32)}};
    TestCache cache{&base};
    // The best block comes from the base until it is set.
    FLOW_CHECK(cache.GetBestBlock() == base.best_block);
    // AccessCoin and HaveCoin read a coin in from the base; Uncache drops a
    // coin read unchanged, and keeps one that was added.
    FLOW_CHECK(!cache.HaveCoinInCache(a) && cache.AccessCoin(a) == base.coins.at(a) && cache.HaveCoinInCache(a));
    cache.Uncache(a);
    FLOW_CHECK(!cache.HaveCoinInCache(a) && cache.HaveCoin(a) && cache.HaveCoinInCache(a));
    cache.Uncache(a);
    FLOW_CHECK(!cache.HaveCoinInCache(a));
    cache.AddCoin(b, MakeCoin(VALUE2));
    cache.Uncache(b);
    FLOW_CHECK(cache.HaveCoinInCache(b));
    // Sync writes the changes and keeps the unspent coins, clean; a spend is
    // written and its entry dropped.
    FLOW_CHECK(cache.SpendCoin(a));
    FLOW_CHECK(!cache.HaveCoinInCache(a) && cache.GetCacheSize() == 2);
    cache.AddCoin(c, MakeCoin(VALUE3));
    const uint256 best{std::span<const uint8_t, 32>{Run(3, 32)}};
    cache.SetBestBlock(best);
    cache.Sync();
    FLOW_CHECK(base.coins.size() == 2 && base.coins.contains(b) && base.coins.contains(c) && !base.coins.contains(a));
    FLOW_CHECK(base.best_block == best);
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 2u);
    FLOW_CHECK(cache.Map().at(b).flags == 0 && cache.Map().at(c).flags == 0);
    // Now clean, a synced coin can be uncached, and spent again later from
    // the base.
    cache.Uncache(b);
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 1u);
    // Flush writes nothing more and empties the cache, buckets and all.
    const size_t writes = base.writes;
    cache.Flush();
    FLOW_CHECK_EQUAL(base.writes, writes);
    FLOW_CHECK_EQUAL(cache.GetCacheSize(), 0u);
    FLOW_CHECK_EQUAL(cache.DynamicMemoryUsage(), TestCache{&base}.DynamicMemoryUsage());
    FLOW_CHECK(cache.SpendCoin(b));
    cache.Flush();
    FLOW_CHECK(!base.coins.contains(b));
}

FLOW_TEST(coins, memory_usage)
{
    // A block from glibc's malloc takes 8 bytes of header, in steps of 16,
    // at least 32, as malloc_usable_size shows; each entry costs a node of
    // the map, and each bucket a pointer, so a thousand coins take at least
    // that much.
    const std::vector<std::pair<size_t, size_t>> chunks = {
        {0, 0}, {1, 32}, {24, 32}, {25, 48}, {40, 48}, {41, 64}, {104, 112}, {144, 160}, {8192, 8208},
    };
    for (const auto& [size, usage] : chunks) FLOW_CHECK_EQUAL(memusage::MallocUsage(size), usage);
    MapCoinsView base;
    TestCache cache{&base};
    for (uint32_t i = 0; i < 1000; ++i) cache.AddCoin(OutPoint{OUTPOINT.txid, i}, MakeCoin(VALUE1));
    const size_t node = sizeof(void*) + sizeof(std::pair<const OutPoint, CoinsCacheEntry>);
    const size_t buckets = cache.Map().bucket_count();
    FLOW_CHECK(cache.DynamicMemoryUsage() >= 1000 * node + sizeof(void*) * buckets);
    FLOW_CHECK_EQUAL(cache.DynamicMemoryUsage(),
                     1000 * memusage::MallocUsage(node) + memusage::MallocUsage(sizeof(void*) * buckets));
}

FLOW_TEST(coins, add_coins_and_have_inputs)
{
    MutableTransaction coinbase;
    coinbase.inputs.resize(1);
    coinbase.locktime = 12;
    coinbase.outputs = {TxOut{50 * COIN, Program{0, Run(0x40, 32)}}, TxOut{1, Program{5, Run(0x50, 2)}}};
    const Transaction cb{coinbase};
    MapCoinsView base;
    TestCache cache{&base};
    AddCoins(cache, cb, 12);
    for (uint32_t i = 0; i < 2; ++i) {
        const Coin& coin = cache.AccessCoin(OutPoint{cb.GetTxid(), i});
        FLOW_CHECK(coin.out == cb.outputs[i] && coin.height == 12 && coin.coinbase);
    }
    FLOW_CHECK(cache.AccessCoin(OutPoint{cb.GetTxid(), 2}).IsSpent());
    // Adding the same outputs again is refused.
    FLOW_CHECK_THROWS(AddCoins(cache, cb, 13), std::logic_error);
    // A transaction spending both has its inputs until one of them is spent.
    MutableTransaction spend;
    spend.inputs.resize(2);
    spend.inputs[0].prevout = OutPoint{cb.GetTxid(), 0};
    spend.inputs[1].prevout = OutPoint{cb.GetTxid(), 1};
    spend.outputs = {TxOut{COIN, Program{0, Run(0x60, 32)}}};
    const Transaction tx{spend};
    FLOW_CHECK(cache.HaveInputs(tx) && cache.HaveInputs(cb));
    AddCoins(cache, tx, 13);
    FLOW_CHECK(!cache.AccessCoin(OutPoint{tx.GetTxid(), 0}).coinbase);
    FLOW_CHECK(cache.SpendCoin(OutPoint{cb.GetTxid(), 1}));
    FLOW_CHECK(!cache.HaveInputs(tx));
}

FLOW_TEST(coins, add_coins_over_coins)
{
    // With check_for_overwrite, an output replaces the coin at its outpoint,
    // beneath the cache or in it, and is FRESH only where the entry was, so
    // that the flush writes it over the old coin. Without, a coin beneath goes
    // unseen and the new one comes out FRESH, which a flush must not send.
    MutableTransaction mtx;
    mtx.inputs.resize(1);
    mtx.inputs[0].prevout = OutPoint{TxidFrom(0x21), 0};
    for (uint8_t i = 0; i < 4; ++i) mtx.outputs.push_back(TxOut{(i + 1) * COIN, Program{0, Run(0x60 + i, 32)}});
    const Transaction tx{mtx};
    const auto at = [&](uint32_t index) { return OutPoint{tx.GetTxid(), index}; };
    // Output 0 lies beneath the cache, output 1 too and was read into it,
    // output 2 was added in the cache, and output 3 is nowhere.
    MapCoinsView base;
    base.coins.emplace(at(0), MakeCoin(VALUE1));
    base.coins.emplace(at(1), MakeCoin(VALUE2));
    TestCache cache{&base};
    FLOW_CHECK(!cache.AccessCoin(at(1)).IsSpent());
    cache.AddCoin(at(2), MakeCoin(VALUE3));
    AddCoins(cache, tx, 9, /*check_for_overwrite=*/true);
    const int flags[] = {DIRTY, DIRTY, DIRTY | FRESH, DIRTY | FRESH};
    for (uint32_t i = 0; i < 4; ++i) {
        const auto it = cache.Map().find(at(i));
        FLOW_CHECK(it != cache.Map().end() && it->second.coin == Coin(tx.outputs[i], 9, false));
        if (it != cache.Map().end()) FLOW_CHECK_EQUAL(int{it->second.flags}, flags[i]);
    }
    cache.Flush();
    FLOW_CHECK_EQUAL(base.fresh_violations, size_t{0});
    for (uint32_t i = 0; i < 4; ++i) FLOW_CHECK(base.coins.at(at(i)) == Coin(tx.outputs[i], 9, false));

    MapCoinsView other;
    other.coins.emplace(at(0), MakeCoin(VALUE1));
    TestCache unchecked{&other};
    AddCoins(unchecked, tx, 9);
    FLOW_CHECK_EQUAL(int{unchecked.Map().at(at(0)).flags}, DIRTY | FRESH);
    unchecked.Flush();
    FLOW_CHECK_EQUAL(other.fresh_violations, size_t{1});
}

FLOW_TEST(coins, simulation)
{
    // Random adds, spends, reads, uncaches, flushes, syncs on a stack of up
    // to four caches over a base, checked against a reference map of the UTXO
    // set: every view on top agrees with it, and after everything is flushed
    // the base holds exactly it. Coverage counters make sure each path ran.
    TestRng rng{"coins simulation"};
    std::vector<OutPoint> outpoints;
    for (uint32_t i = 0; i < 400; ++i) {
        const std::vector<uint8_t> hash = rng.Next(32);
        outpoints.emplace_back(Txid::FromUint256(uint256{std::span<const uint8_t, 32>{hash}}), rng.Word() % 4);
    }
    std::map<OutPoint, Coin> reference;
    MapCoinsView base;
    std::vector<std::unique_ptr<TestCache>> stack;
    stack.push_back(std::make_unique<TestCache>(&base));
    size_t added = 0, readded = 0, refused = 0, spent = 0, missed = 0, uncached = 0, flushed = 0, synced = 0;
    size_t pushed = 0, popped = 0, mismatches = 0;
    auto check_all = [&]() {
        for (const OutPoint& o : outpoints) {
            const std::optional<Coin> coin = stack.back()->GetCoin(o);
            const auto it = reference.find(o);
            if (coin.has_value() != (it != reference.end()) || (coin && *coin != it->second)) ++mismatches;
        }
    };
    for (int step = 0; step < 40'000; ++step) {
        TestCache& top = *stack.back();
        const OutPoint& o = outpoints[rng.Below(outpoints.size())];
        const uint32_t choice = rng.Word() % 100;
        if (choice < 40) {
            const Coin coin{TxOut{static_cast<Amount>(rng.Below(MAX_MONEY)), Program{0, rng.Next(32)}},
                            rng.Word() % 1'000'000, rng.Word() % 2 == 0};
            if (reference.contains(o)) {
                // AddCoin sees only an unspent coin in its own cache, as no
                // block can add an outpoint twice: read the coin in first.
                if (!top.HaveCoin(o)) ++mismatches;
                bool threw = false;
                try {
                    top.AddCoin(o, Coin{coin});
                } catch (const std::logic_error&) {
                    threw = true;
                }
                if (!threw) ++mismatches;
                ++refused;
            } else {
                if (top.Map().contains(o)) ++readded; // over a spend not yet written down
                top.AddCoin(o, Coin{coin});
                reference[o] = coin;
                ++added;
            }
        } else if (choice < 75) {
            Coin moved;
            const bool ok = top.SpendCoin(o, &moved);
            const auto it = reference.find(o);
            if (ok != (it != reference.end()) || (ok && moved != it->second)) ++mismatches;
            if (ok) {
                reference.erase(it);
                ++spent;
            } else {
                ++missed;
            }
        } else if (choice < 90) {
            const std::optional<Coin> coin = top.GetCoin(o);
            const auto it = reference.find(o);
            if (coin.has_value() != (it != reference.end()) || (coin && *coin != it->second)) ++mismatches;
            if (top.HaveCoin(o) != coin.has_value() || top.AccessCoin(o).IsSpent() == coin.has_value()) ++mismatches;
        } else if (choice < 95) {
            stack[rng.Below(stack.size())]->Uncache(o);
            ++uncached;
        } else if (choice < 97) {
            if (rng.Word() % 2 == 0) {
                top.Flush();
                ++flushed;
            } else {
                top.Sync();
                ++synced;
            }
        } else if (choice < 98 && stack.size() < 4) {
            stack.push_back(std::make_unique<TestCache>(stack.back().get()));
            ++pushed;
        } else if (choice < 99 && stack.size() > 1) {
            top.Flush();
            stack.pop_back();
            ++popped;
        }
        if (step % 2'000 == 0) check_all();
    }
    check_all();
    while (!stack.empty()) {
        stack.back()->Flush();
        stack.pop_back();
    }
    FLOW_CHECK_EQUAL(mismatches, 0u);
    FLOW_CHECK(base.coins == reference);
    FLOW_CHECK_EQUAL(base.fresh_violations, 0u);
    FLOW_CHECK(added > 1000 && readded > 10 && refused > 1000 && spent > 1000 && missed > 1000);
    FLOW_CHECK(uncached > 100 && flushed > 50 && synced > 50 && pushed > 10 && popped > 10);
}
