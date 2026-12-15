// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <primitives/transaction.h>

#include <crypto/sha3.h>
#include <hash.h>

#include <stdexcept>

namespace flow {
namespace {

const crypto::CSHAKE256& TxidHasher()
{
    static const crypto::CSHAKE256 hasher{"FLC/txid"};
    return hasher;
}

const crypto::CSHAKE256& WtxidHasher()
{
    static const crypto::CSHAKE256 hasher{"FLC/wtxid"};
    return hasher;
}

template <typename Tx>
Txid ComputeTxid(const Tx& tx)
{
    HashWriter writer{TxidHasher()};
    SerializeTransaction(tx, writer, false);
    return Txid::FromUint256(writer.GetHash());
}

template <typename Tx>
Wtxid ComputeWtxid(const Tx& tx)
{
    HashWriter writer{WtxidHasher()};
    SerializeTransaction(tx, writer, true);
    return Wtxid::FromUint256(writer.GetHash());
}

} // namespace

Txid MutableTransaction::GetTxid() const { return ComputeTxid(*this); }

Wtxid MutableTransaction::GetWtxid() const { return ComputeWtxid(*this); }

// The hashes are members declared after the fields, so the fields are set when they are computed.
Transaction::Transaction(const MutableTransaction& tx)
    : version{tx.version}, inputs{tx.inputs}, outputs{tx.outputs}, locktime{tx.locktime},
      m_txid{ComputeTxid(*this)}, m_wtxid{ComputeWtxid(*this)}
{
}

Transaction::Transaction(MutableTransaction&& tx)
    : version{tx.version}, inputs{std::move(tx.inputs)}, outputs{std::move(tx.outputs)}, locktime{tx.locktime},
      m_txid{ComputeTxid(*this)}, m_wtxid{ComputeWtxid(*this)}
{
}

Amount Transaction::GetValueOut() const
{
    Amount total = 0;
    for (const TxOut& output : outputs) {
        // Both terms are at most MAX_MONEY, so the sum cannot overflow.
        if (!MoneyRange(output.amount) || !MoneyRange(total + output.amount)) {
            throw std::runtime_error{"GetValueOut: value out of range"};
        }
        total += output.amount;
    }
    return total;
}

size_t Transaction::GetTotalSize() const { return GetSerializeSize(*this); }

} // namespace flow
