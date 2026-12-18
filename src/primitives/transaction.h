// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Transactions (doc/SPEC.md, sections 3.2 and 3.4): a version, inputs,
// outputs, a 64-bit locktime, and a witness stack per input that the txid
// does not cover. On the wire the witnesses follow the locktime, so the
// txid hashes a prefix of the serialization and the wtxid all of it.

#ifndef FLOWCOIN_PRIMITIVES_TRANSACTION_H
#define FLOWCOIN_PRIMITIVES_TRANSACTION_H

#include <consensus/amount.h>
#include <serialize.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace flow {

/** A hash that identifies a transaction; the tag keeps txids and wtxids apart. */
template <typename Tag>
class TransactionId
{
public:
    constexpr TransactionId() noexcept = default;
    static TransactionId FromUint256(const uint256& hash) noexcept
    {
        TransactionId id;
        id.m_hash = hash;
        return id;
    }

    const uint256& ToUint256() const noexcept { return m_hash; }
    std::string ToHex() const { return m_hash.ToHex(); }
    bool IsNull() const noexcept { return m_hash.IsNull(); }

    friend bool operator==(const TransactionId&, const TransactionId&) = default;
    friend std::strong_ordering operator<=>(const TransactionId&, const TransactionId&) = default;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        m_hash.Serialize(s);
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        m_hash.Unserialize(s);
    }

private:
    uint256 m_hash;
};

/** cSHAKE256(S = "FLC/txid") of the serialization without witnesses. */
using Txid = TransactionId<struct TxidTag>;
/** cSHAKE256(S = "FLC/wtxid") of the whole serialization. */
using Wtxid = TransactionId<struct WtxidTag>;

/** The output an input spends. */
struct OutPoint {
    static constexpr uint32_t NULL_INDEX{0xFFFFFFFF};

    Txid txid;
    uint32_t index{NULL_INDEX};

    OutPoint() = default;
    OutPoint(const Txid& txid_in, uint32_t index_in) noexcept : txid{txid_in}, index{index_in} {}

    /** The outpoint of a coinbase input: no txid, index 0xFFFFFFFF. */
    bool IsNull() const noexcept { return txid.IsNull() && index == NULL_INDEX; }

    friend bool operator==(const OutPoint&, const OutPoint&) = default;
    friend std::strong_ordering operator<=>(const OutPoint&, const OutPoint&) = default;

    SERIALIZE_METHODS(OutPoint, obj) { READWRITE(obj.txid, obj.index); }
};

/**
 * What an output is locked to: a version byte and 2 to 64 bytes. v0 is a
 * 32-byte SLH-DSA public key and v1 a 32-byte script hash; any other
 * version can be spent by anyone until a soft fork gives it a meaning. A
 * length outside 2 to 64 is not a valid encoding and fails to deserialize.
 * The bytes are stored inline, without a heap allocation.
 */
class Program
{
public:
    static constexpr size_t MIN_LENGTH{2};
    static constexpr size_t MAX_LENGTH{64};

    /** Not a valid program: version 0 with no bytes. It cannot be serialized and read back. */
    Program() = default;
    Program(uint8_t version, std::span<const uint8_t> bytes) noexcept : m_version{version}
    {
        assert(bytes.size() >= MIN_LENGTH && bytes.size() <= MAX_LENGTH);
        m_length = static_cast<uint8_t>(bytes.size());
        std::ranges::copy(bytes, m_bytes.begin());
    }

    uint8_t version() const noexcept { return m_version; }
    size_t size() const noexcept { return m_length; }
    std::span<const uint8_t> bytes() const noexcept { return std::span{m_bytes}.first(m_length); }

    // The bytes past the length are always zero, so whole arrays can be compared.
    friend bool operator==(const Program&, const Program&) = default;

    /** The version, the length as a CompactSize, the bytes. */
    template <WriteStream S>
    void Serialize(S& s) const
    {
        ::flow::Serialize(s, m_version);
        WriteCompactSize(s, m_length);
        s.write(bytes());
    }

    template <ReadStream S>
    void Unserialize(S& s)
    {
        ::flow::Unserialize(s, m_version);
        const uint64_t length = ReadCompactSize(s);
        if (length < MIN_LENGTH || length > MAX_LENGTH) throw DeserializeError{"program length out of range"};
        m_length = static_cast<uint8_t>(length);
        m_bytes.fill(0);
        s.read(std::span{m_bytes}.first(m_length));
    }

private:
    uint8_t m_version{0};
    uint8_t m_length{0};
    std::array<uint8_t, MAX_LENGTH> m_bytes{};
};

/** The stack of byte strings that authorizes spending an input. */
using Witness = std::vector<std::vector<uint8_t>>;

struct TxIn {
    /** The sequence of an input that neither waits for a locktime nor locks itself. */
    static constexpr uint32_t SEQUENCE_FINAL{0xFFFFFFFF};

    OutPoint prevout;
    uint32_t sequence{SEQUENCE_FINAL};
    /** Not part of the serialization of the input: the transaction writes it after its locktime. */
    Witness witness;

    friend bool operator==(const TxIn&, const TxIn&) = default;

    /** The outpoint and the sequence; not the witness. */
    SERIALIZE_METHODS(TxIn, obj) { READWRITE(obj.prevout, obj.sequence); }
};

struct TxOut {
    Amount amount{0};
    Program program;

    friend bool operator==(const TxOut&, const TxOut&) = default;

    SERIALIZE_METHODS(TxOut, obj) { READWRITE(obj.amount, obj.program); }
};

/**
 * The fields of a transaction (Tx is MutableTransaction or Transaction): the
 * body the txid covers and, with_witness, the witness of each input after it.
 */
template <WriteStream S, typename Tx>
void SerializeTransaction(const Tx& tx, S& s, bool with_witness)
{
    Serialize(s, tx.version);
    Serialize(s, tx.inputs);
    Serialize(s, tx.outputs);
    Serialize(s, tx.locktime);
    if (with_witness) {
        for (const TxIn& input : tx.inputs) Serialize(s, input.witness);
    }
}

/** A transaction whose fields can still change. */
struct MutableTransaction {
    uint32_t version{1};
    std::vector<TxIn> inputs;
    std::vector<TxOut> outputs;
    uint64_t locktime{0};

    MutableTransaction() = default;
    template <ReadStream S>
    MutableTransaction(deserialize_type, S& s)
    {
        Unserialize(s);
    }

    /** Computed on each call. */
    Txid GetTxid() const;
    Wtxid GetWtxid() const;

    friend bool operator==(const MutableTransaction&, const MutableTransaction&) = default;

    template <WriteStream S>
    void Serialize(S& s) const
    {
        SerializeTransaction(*this, s, true);
    }

    template <ReadStream S>
    void Unserialize(S& s)
    {
        ::flow::Unserialize(s, version);
        ::flow::Unserialize(s, inputs);
        ::flow::Unserialize(s, outputs);
        ::flow::Unserialize(s, locktime);
        for (TxIn& input : inputs) ::flow::Unserialize(s, input.witness);
    }
};

class SpanReader;
class Transaction;
using TransactionRef = std::shared_ptr<const Transaction>;

/**
 * Reads a CompactSize count and then that many transactions from s, as
 * Unserialize does, but hashes them afterwards from the bytes they were read
 * from, many at a time (crypto::CSHAKE256Batch): with AVX2, about twice as
 * fast as hashing each one as it is read. Those bytes are what Serialize
 * writes, since a field reads only from the encoding it is written as.
 */
void UnserializeTransactions(SpanReader& s, std::vector<TransactionRef>& transactions);

/** A transaction that no longer changes, with its txid and wtxid computed once. */
class Transaction
{
public:
    const uint32_t version;
    const std::vector<TxIn> inputs;
    const std::vector<TxOut> outputs;
    const uint64_t locktime;

    explicit Transaction(const MutableTransaction& tx);
    explicit Transaction(MutableTransaction&& tx);
    template <ReadStream S>
    Transaction(deserialize_type, S& s) : Transaction{MutableTransaction{deserialize, s}}
    {
    }

    /** The hashes UnserializeTransactions computed from the bytes of a transaction, which only it can make. */
    class Hashes
    {
    public:
        const Txid txid;
        const Wtxid wtxid;

    private:
        friend void UnserializeTransactions(SpanReader& s, std::vector<TransactionRef>& transactions);
        Hashes(const Txid& txid_in, const Wtxid& wtxid_in) noexcept : txid{txid_in}, wtxid{wtxid_in} {}
    };
    /** The transaction with the hashes UnserializeTransactions computed for it. */
    Transaction(MutableTransaction&& tx, const Hashes& hashes);

    const Txid& GetTxid() const noexcept { return m_txid; }
    const Wtxid& GetWtxid() const noexcept { return m_wtxid; }

    /** One input, spending the null outpoint. */
    bool IsCoinbase() const noexcept { return inputs.size() == 1 && inputs[0].prevout.IsNull(); }

    /** The sum of the output amounts. Throws std::runtime_error if an amount or the sum leaves MoneyRange. */
    Amount GetValueOut() const;

    /** The size of the serialization, witnesses included. */
    size_t GetTotalSize() const;

    /** Two transactions are the same if all their bytes are. */
    friend bool operator==(const Transaction& a, const Transaction& b) noexcept { return a.m_wtxid == b.m_wtxid; }

    template <WriteStream S>
    void Serialize(S& s) const
    {
        SerializeTransaction(*this, s, true);
    }

private:
    const Txid m_txid;
    const Wtxid m_wtxid;
};

template <typename Tx>
TransactionRef MakeTransactionRef(Tx&& tx)
{
    return std::make_shared<const Transaction>(std::forward<Tx>(tx));
}

} // namespace flow

#endif // FLOWCOIN_PRIMITIVES_TRANSACTION_H
