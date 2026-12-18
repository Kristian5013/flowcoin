// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Helpers for the tests of transactions and blocks: byte strings, the
// serialization of an object, cSHAKE256 straight from crypto/sha3.h, the
// two transactions whose bytes and hashes the tests spell out, and random
// transactions.

#ifndef FLOWCOIN_TEST_UTIL_PRIMITIVES_H
#define FLOWCOIN_TEST_UTIL_PRIMITIVES_H

#include <consensus/amount.h>
#include <crypto/sha3.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace flow::test {

using Bytes = std::vector<uint8_t>;

template <typename T>
Bytes Ser(const T& obj)
{
    Bytes out;
    VectorWriter{out} << obj;
    return out;
}

/** Read a T that takes up all of bytes. */
template <typename T>
T Unser(const Bytes& bytes)
{
    SpanReader reader{bytes};
    T obj{};
    reader >> obj;
    if (!reader.empty()) throw DeserializeError{"bytes left over"};
    return obj;
}

inline Bytes Hex(std::string_view hex) { return TryParseHex(hex).value(); }

inline Bytes Concat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

/** count bytes, counting up from first. */
inline Bytes Run(uint8_t first, size_t count)
{
    Bytes out(count);
    for (size_t i = 0; i < count; ++i) out[i] = static_cast<uint8_t>(first + i);
    return out;
}

/** The uint256 whose bytes count up from first. */
inline uint256 HashFrom(uint8_t first)
{
    const Bytes bytes = Run(first, uint256::SIZE);
    return uint256{std::span<const uint8_t, uint256::SIZE>{bytes}};
}

inline Txid TxidFrom(uint8_t first) { return Txid::FromUint256(HashFrom(first)); }

/** cSHAKE256 straight from crypto/sha3.h, without HashWriter. */
inline uint256 CShake(std::string_view customization, std::span<const uint8_t> data)
{
    crypto::CSHAKE256 hasher{customization};
    hasher.Write(data);
    std::array<uint8_t, uint256::SIZE> out{};
    hasher.Squeeze(out);
    return uint256{out};
}

/**
 * The transaction transaction_tests.cpp spells out, 458 bytes: two inputs,
 * the first with a witness of two items, and two outputs. It passes
 * CheckTransaction.
 */
inline MutableTransaction KnownTransaction()
{
    MutableTransaction tx;
    tx.version = 2;
    tx.inputs.resize(2);
    tx.inputs[0].prevout = OutPoint{TxidFrom(0x00), 1};
    tx.inputs[0].sequence = 0xFFFFFFFE;
    tx.inputs[0].witness = {Hex("deadbeef"), Bytes(300, 0x5a)};
    tx.inputs[1].prevout = OutPoint{TxidFrom(0x20), 0x01020304};
    tx.outputs = {TxOut{50 * COIN, Program{0, Run(0xa0, 32)}}, TxOut{1, Program{5, Hex("abcd")}}};
    tx.locktime = 0x0102030405060708;
    return tx;
}

/**
 * A coinbase, 102 bytes: the null outpoint with the final sequence, 50 FLC
 * to a v0 program, locktime (the height) 1 and the miner data "Flow". It
 * passes CheckTransaction.
 */
inline MutableTransaction Coinbase()
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].witness = {Hex("466c6f77")};
    tx.outputs = {TxOut{50 * COIN, Program{0, Run(0x40, 32)}}};
    tx.locktime = 1;
    return tx;
}

/** Whether a and b hold the same transactions in the same order: the same bytes, txids and wtxids. */
inline bool SameTransactions(const std::vector<TransactionRef>& a, const std::vector<TransactionRef>& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (Ser(*a[i]) != Ser(*b[i]) || a[i]->GetTxid() != b[i]->GetTxid() || a[i]->GetWtxid() != b[i]->GetWtxid()) {
            return false;
        }
    }
    return true;
}

/**
 * Any number of inputs and outputs below 4, witness items on both sides of
 * the 253-byte CompactSize step, and any values in the fields: whatever
 * serializes, whether or not CheckTransaction would accept it.
 */
inline MutableTransaction RandomTransaction(FastRandomContext& rng)
{
    MutableTransaction tx;
    tx.version = rng.Rand32();
    tx.inputs.resize(rng.RandRange(size_t{4}));
    for (TxIn& input : tx.inputs) {
        std::array<uint8_t, 32> txid{};
        rng.FillRand(txid);
        const uint32_t index = rng.RandBool() ? OutPoint::NULL_INDEX : rng.Rand32();
        input.prevout = OutPoint{Txid::FromUint256(uint256{txid}), index};
        input.sequence = rng.Rand32();
        input.witness.resize(rng.RandRange(size_t{4}));
        for (Bytes& item : input.witness) item = rng.RandBytes(rng.RandRange(size_t{300}));
    }
    tx.outputs.resize(rng.RandRange(size_t{4}));
    for (TxOut& output : tx.outputs) {
        output.amount = static_cast<Amount>(rng.Rand64());
        // Half the programs are v0 or v1, the others of any version.
        const uint32_t version = rng.RandBool() ? rng.RandRange(uint32_t{2}) : rng.Rand32();
        const size_t length = Program::MIN_LENGTH + rng.RandRange(Program::MAX_LENGTH - Program::MIN_LENGTH + 1);
        output.program = Program{static_cast<uint8_t>(version), rng.RandBytes(length)};
    }
    tx.locktime = rng.Rand64();
    return tx;
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_PRIMITIVES_H
