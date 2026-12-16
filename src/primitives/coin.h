// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The coin (doc/SPEC.md, sections 3.4 and 4): an unspent transaction output
// and where it was born, after Bitcoin Core's Coin, in the encoding Core's
// coins database uses. A v0 coinbase of 50 FLC is 38 bytes.

#ifndef FLOWCOIN_PRIMITIVES_COIN_H
#define FLOWCOIN_PRIMITIVES_COIN_H

#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <serialize.h>

#include <cassert>
#include <cstdint>

namespace flow {

/** An unspent TxOut: the output, the height of the block that created it, and
 *  whether it is a coinbase's. */
struct Coin
{
    /** The highest height a coin carries: the height and the coinbase flag
     *  share one uint32_t, as in Bitcoin Core. Forty thousand years of blocks. */
    static constexpr uint32_t MAX_HEIGHT{0x7FFF'FFFF};

    TxOut out;
    uint32_t height{0};
    bool coinbase{false};

    friend bool operator==(const Coin&, const Coin&) = default;

    /** Whether the coin is spent: it has no program, as a default Coin has
     *  none. A cache keeps a spent coin until it has passed the spend on to
     *  the view beneath it. */
    bool IsSpent() const noexcept { return out.program.size() == 0; }
    void Clear() noexcept { *this = Coin{}; }

    /** The compressed amount, the program as it is (version, length, bytes),
     *  then height * 2 + coinbase as a varint. */
    template <WriteStream S>
    void Serialize(S& s) const
    {
        assert(!IsSpent());
        assert(MoneyRange(out.amount));
        assert(height <= MAX_HEIGHT);
        CompressAmount(s, out.amount);
        out.program.Serialize(s);
        const uint32_t code{height * 2 + (coinbase ? 1u : 0u)};
        flow::Serialize(s, VARINT(code));
    }

    /** Refuses an amount outside MoneyRange and a code wider than a uint32_t,
     *  so a damaged record is an error and not a different coin. */
    template <ReadStream S>
    void Unserialize(S& s)
    {
        out.amount = DecompressAmount<Amount>(s);
        if (!MoneyRange(out.amount)) throw DeserializeError{"coin amount outside MoneyRange"};
        out.program.Unserialize(s);
        uint32_t code{0};
        VarInt field{code};
        flow::Unserialize(s, field);
        height = code >> 1;
        coinbase = (code & 1) != 0;
    }
};

} // namespace flow

#endif // FLOWCOIN_PRIMITIVES_COIN_H
