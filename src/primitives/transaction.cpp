// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <primitives/transaction.h>

#include <crypto/sha3.h>
#include <hash.h>
#include <streams.h>

#include <algorithm>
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

Transaction::Transaction(MutableTransaction&& tx, const Hashes& hashes)
    : version{tx.version}, inputs{std::move(tx.inputs)}, outputs{std::move(tx.outputs)}, locktime{tx.locktime},
      m_txid{hashes.txid}, m_wtxid{hashes.wtxid}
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

void UnserializeTransactions(SpanReader& s, std::vector<TransactionRef>& transactions)
{
    // A transaction as read, and the bytes it was read from: the body, which
    // the txid covers, then the witnesses.
    struct Read {
        MutableTransaction tx;
        std::span<const uint8_t> bytes;
        size_t body_size{0};
    };
    const uint64_t count = ReadCompactSize(s);
    transactions.clear();
    std::vector<Read> reads;
    // As Unserialize does, allocate for the transactions read, not for the
    // count, which costs nothing to make up.
    size_t allocated = 0;
    while (allocated < count) {
        allocated = static_cast<size_t>(std::min<uint64_t>(count, allocated + MAX_VECTOR_ALLOCATE / sizeof(Read)));
        reads.reserve(allocated);
        while (reads.size() < allocated) {
            const std::span<const uint8_t> rest = s.remaining();
            Read& read = reads.emplace_back();
            s >> read.tx;
            read.bytes = rest.first(rest.size() - s.size());
            size_t witness_size = 0;
            for (const TxIn& input : read.tx.inputs) witness_size += GetSerializeSize(input.witness);
            read.body_size = read.bytes.size() - witness_size;
        }
    }

    std::vector<uint256> hashes(2 * reads.size());
    std::vector<crypto::CSHAKE256Job> jobs;
    jobs.reserve(hashes.size());
    for (size_t i = 0; i < reads.size(); ++i) {
        const std::span<const uint8_t> body = reads[i].bytes.first(reads[i].body_size);
        jobs.push_back({&TxidHasher(), body, std::span<uint8_t, uint256::SIZE>{hashes[2 * i].data(), uint256::SIZE}});
        jobs.push_back({&WtxidHasher(), reads[i].bytes,
                        std::span<uint8_t, uint256::SIZE>{hashes[2 * i + 1].data(), uint256::SIZE}});
    }
    crypto::CSHAKE256Batch(jobs);

    transactions.reserve(reads.size());
    for (size_t i = 0; i < reads.size(); ++i) {
        const Transaction::Hashes given{Txid::FromUint256(hashes[2 * i]), Wtxid::FromUint256(hashes[2 * i + 1])};
        transactions.push_back(std::make_shared<const Transaction>(std::move(reads[i].tx), given));
    }
}

} // namespace flow
