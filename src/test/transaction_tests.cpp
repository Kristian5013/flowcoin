// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Transaction tests (primitives/transaction.h, consensus/tx_check.h): the
// encoding, txid and wtxid of a transaction built by hand, with the hashes
// from an independent cSHAKE256; round trips and canonical encodings of
// random transactions; and each rule of CheckTransaction at its bounds.

#include <test/util/framework.h>

#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <crypto/sha3.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

using namespace flow;

namespace {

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

Bytes Hex(std::string_view hex) { return TryParseHex(hex).value(); }

Bytes Concat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

/** count bytes, counting up from first. */
Bytes Run(uint8_t first, size_t count)
{
    Bytes out(count);
    for (size_t i = 0; i < count; ++i) out[i] = static_cast<uint8_t>(first + i);
    return out;
}

Bytes WriteCS(uint64_t n)
{
    Bytes out;
    VectorWriter writer{out};
    WriteCompactSize(writer, n);
    return out;
}

/** The txid whose bytes count up from first. */
Txid TxidFrom(uint8_t first)
{
    const Bytes bytes = Run(first, 32);
    return Txid::FromUint256(uint256{std::span<const uint8_t, 32>{bytes}});
}

/** cSHAKE256 straight from crypto/sha3.h, without HashWriter. */
uint256 CShake(std::string_view customization, std::span<const uint8_t> data)
{
    crypto::CSHAKE256 hasher{customization};
    hasher.Write(data);
    std::array<uint8_t, 32> out{};
    hasher.Squeeze(out);
    return uint256{out};
}

/** The transaction known_encoding spells out. It passes CheckTransaction. */
MutableTransaction KnownTransaction()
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

/** A coinbase that passes CheckTransaction. */
MutableTransaction Coinbase()
{
    MutableTransaction tx;
    tx.inputs.resize(1); // the null outpoint, the final sequence
    tx.inputs[0].witness = {Hex("466c6f77")};
    tx.outputs = {TxOut{50 * COIN, Program{0, Run(0x40, 32)}}};
    tx.locktime = 1; // the block height
    return tx;
}

/**
 * Any number of inputs and outputs below 4, witness items on both sides of
 * the 253-byte CompactSize step, and any values in the fields: whatever
 * serializes, whether or not CheckTransaction would accept it.
 */
MutableTransaction RandomTransaction(FastRandomContext& rng)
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

/** Flip a byte, cut the end off, append bytes, or turn a byte into a CompactSize marker. */
void Damage(Bytes& bytes, FastRandomContext& rng)
{
    switch (rng.RandRange(4)) {
    case 0:
        if (!bytes.empty()) bytes[rng.RandRange(bytes.size())] ^= static_cast<uint8_t>(1 + rng.RandRange(255));
        break;
    case 1:
        bytes.resize(rng.RandRange(bytes.size() + 1));
        break;
    case 2: {
        const Bytes extra = rng.RandBytes(1 + rng.RandRange(size_t{8}));
        bytes.insert(bytes.end(), extra.begin(), extra.end());
        break;
    }
    default:
        if (!bytes.empty()) bytes[rng.RandRange(bytes.size())] = static_cast<uint8_t>(253 + rng.RandRange(3));
    }
}

bool SameFields(const Transaction& tx, const MutableTransaction& mtx)
{
    return tx.version == mtx.version && tx.inputs == mtx.inputs && tx.outputs == mtx.outputs &&
           tx.locktime == mtx.locktime;
}

/** CheckTransaction's reject reason, or "" if it accepts the transaction. */
std::string Reject(MutableTransaction mtx)
{
    TxValidationState state;
    const bool valid = CheckTransaction(Transaction{std::move(mtx)}, state);
    if (valid != state.IsValid()) return "result and state disagree";
    return valid ? std::string{} : state.GetRejectReason();
}

} // namespace

FLOW_TEST(transaction, known_encoding)
{
    // The encoding of a transaction built by hand, field by field (docs/SPEC.md,
    // section 3.4). The hashes come from an independent cSHAKE256: Keccak in
    // Python, checked against hashlib and the NIST KMAC256 samples.
    const Bytes body = Concat({
        Hex("02000000"),                                              // version 2
        Hex("02"),                                                    // two inputs:
        Run(0x00, 32), Hex("01000000"), Hex("feffffff"),              //   txid, index 1, sequence
        Run(0x20, 32), Hex("04030201"), Hex("ffffffff"),              //   txid, index 0x01020304, final
        Hex("02"),                                                    // two outputs:
        Hex("00f2052a01000000"), Hex("00"), Hex("20"), Run(0xa0, 32), //   50 FLC, v0, 32 bytes
        Hex("0100000000000000"), Hex("05"), Hex("02"), Hex("abcd"),   //   1 unit, v5, 2 bytes
        Hex("0807060504030201"),                                      // locktime
    });
    const Bytes witnesses = Concat({
        Hex("02"), Hex("04deadbeef"), Hex("fd2c01"), Bytes(300, 0x5a), // two items, of 4 and 300 bytes
        Hex("00"),                                                     // no items
    });
    const Bytes all = Concat({body, witnesses});
    const MutableTransaction mtx = KnownTransaction();
    FLOW_CHECK(Ser(mtx) == all);
    const Transaction tx{mtx};
    FLOW_CHECK(Ser(tx) == all);
    FLOW_CHECK_EQUAL(tx.GetTotalSize(), size_t{458});

    FLOW_CHECK_EQUAL(tx.GetTxid().ToHex(), "3d2d92b2a564d2e4231d9ae8ec54bb37223cc255801eba800eea6152604d18fc");
    FLOW_CHECK_EQUAL(tx.GetWtxid().ToHex(), "e1372eda58c3292408cfca0df1f70bdd4d5e01162ef1b37c2a1a72b5e697a352");
    FLOW_CHECK(tx.GetTxid().ToUint256() == CShake("FLC/txid", body));
    FLOW_CHECK(tx.GetWtxid().ToUint256() == CShake("FLC/wtxid", all));
    FLOW_CHECK(mtx.GetTxid() == tx.GetTxid());
    FLOW_CHECK(mtx.GetWtxid() == tx.GetWtxid());

    // The bytes read back as either type.
    SpanReader reader{all};
    const Transaction read{deserialize, reader};
    FLOW_CHECK(reader.empty() && SameFields(read, mtx));
    FLOW_CHECK(read.GetTxid() == tx.GetTxid() && read.GetWtxid() == tx.GetWtxid());
    SpanReader mreader{all};
    FLOW_CHECK((MutableTransaction{deserialize, mreader} == mtx) && mreader.empty());

    // A new transaction starts at version 1 with locktime 0.
    FLOW_CHECK(MutableTransaction{}.version == 1 && MutableTransaction{}.locktime == 0);
}

FLOW_TEST(transaction, round_trip)
{
    // Random transactions, also ones with no inputs or outputs, read back
    // equal. The txid hashes the serialization without its witnesses, which
    // are its tail, and the wtxid all of it.
    FastRandomContext rng{std::array<uint8_t, 32>{3}};
    bool ok = true;
    std::vector<TransactionRef> refs;
    for (int i = 0; i < 300; ++i) {
        const MutableTransaction mtx = RandomTransaction(rng);
        const Bytes bytes = Ser(mtx);
        SpanReader mreader{bytes};
        ok = ok && MutableTransaction{deserialize, mreader} == mtx && mreader.empty();
        SpanReader reader{bytes};
        const Transaction tx{deserialize, reader};
        ok = ok && reader.empty() && SameFields(tx, mtx) && Ser(tx) == bytes && tx.GetTotalSize() == bytes.size();

        Bytes tail;
        for (const TxIn& input : mtx.inputs) {
            const Bytes witness = Ser(input.witness);
            tail.insert(tail.end(), witness.begin(), witness.end());
        }
        ok = ok && std::ranges::equal(std::span{bytes}.last(tail.size()), tail);
        ok = ok && tx.GetTxid().ToUint256() == CShake("FLC/txid", std::span{bytes}.first(bytes.size() - tail.size()));
        ok = ok && tx.GetWtxid().ToUint256() == CShake("FLC/wtxid", bytes);
        ok = ok && mtx.GetTxid() == tx.GetTxid() && mtx.GetWtxid() == tx.GetWtxid();
        refs.push_back(MakeTransactionRef(mtx));
    }
    FLOW_CHECK(ok);

    // A vector of TransactionRef, as a block holds them.
    const Bytes all = Ser(refs);
    SpanReader reader{all};
    std::vector<TransactionRef> read;
    reader >> read;
    FLOW_CHECK(reader.empty() && read.size() == refs.size());
    bool same = read.size() == refs.size();
    for (size_t i = 0; same && i < read.size(); ++i) same = *read[i] == *refs[i] && Ser(*read[i]) == Ser(*refs[i]);
    FLOW_CHECK(same);
}

FLOW_TEST(transaction, accepted_encodings_are_canonical)
{
    // Damaged encodings of random transactions: whatever the reader accepts,
    // writing it again gives back exactly the bytes it read.
    FastRandomContext rng{std::array<uint8_t, 32>{4}};
    int accepted = 0, rejected = 0;
    bool canonical = true;
    for (int i = 0; i < 10000; ++i) {
        Bytes bytes = Ser(RandomTransaction(rng));
        Damage(bytes, rng);
        SpanReader reader{bytes};
        try {
            const MutableTransaction tx{deserialize, reader};
            const size_t used = bytes.size() - reader.size();
            canonical = canonical && Ser(tx) == Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(used));
            ++accepted;
        } catch (const DeserializeError&) {
            ++rejected;
        }
    }
    FLOW_CHECK(canonical);
    FLOW_CHECK(accepted > 1000 && rejected > 1000); // both paths ran often
}

FLOW_TEST(transaction, program_lengths)
{
    // A program is its version, its length as a CompactSize and its bytes,
    // 2 to 64 of them; any other length is not an encoding of anything.
    const Program p{7, Hex("abcd")};
    FLOW_CHECK(p.version() == 7 && p.size() == 2 && std::ranges::equal(p.bytes(), Hex("abcd")));
    FLOW_CHECK(Ser(p) == Hex("0702abcd"));
    for (const size_t length : {size_t{2}, size_t{3}, size_t{32}, size_t{63}, size_t{64}}) {
        const Program q{9, Run(0x10, length)};
        FLOW_CHECK(Ser(q) == Concat({Hex("09"), WriteCS(length), Run(0x10, length)}));
        FLOW_CHECK(Unser<Program>(Ser(q)) == q);
    }
    for (const size_t length : {size_t{0}, size_t{1}, size_t{65}, size_t{253}}) {
        FLOW_CHECK_THROWS(Unser<Program>(Concat({Hex("09"), WriteCS(length), Bytes(length, 0x77)})), DeserializeError);
    }
    // A length in a longer CompactSize than it needs is refused, as everywhere.
    FLOW_CHECK_THROWS(Unser<Program>(Hex("09fd0200abcd")), DeserializeError);
    // A default Program has no bytes: it can be written but not read back.
    FLOW_CHECK_THROWS(Unser<Program>(Ser(Program{})), DeserializeError);

    // Reading a short program over a long one leaves nothing of the long one.
    Program reused{1, Run(0xe0, 64)};
    const Bytes short_program = Ser(Program{1, Hex("abcd")});
    SpanReader reader{short_program};
    reader >> reused;
    FLOW_CHECK(reused == (Program{1, Hex("abcd")}));
    FLOW_CHECK(reused.size() == 2 && std::ranges::equal(reused.bytes(), Hex("abcd")));
}

FLOW_TEST(transaction, witness_is_not_in_txid)
{
    // A change to a witness changes the wtxid and not the txid; a change to
    // anything else changes both.
    const MutableTransaction base = KnownTransaction();
    const Txid txid = base.GetTxid();
    const Wtxid wtxid = base.GetWtxid();
    auto witness_only = [&](const MutableTransaction& m) { return m.GetTxid() == txid && m.GetWtxid() != wtxid; };
    auto both = [&](const MutableTransaction& m) { return m.GetTxid() != txid && m.GetWtxid() != wtxid; };

    MutableTransaction m = base;
    m.inputs[0].witness[1][299] ^= 1;
    FLOW_CHECK(witness_only(m));
    m = base;
    m.inputs[1].witness.emplace_back(); // an empty item
    FLOW_CHECK(witness_only(m));
    m = base;
    m.inputs[1].witness.push_back(m.inputs[0].witness.back()); // the same item on the other input
    m.inputs[0].witness.pop_back();
    FLOW_CHECK(witness_only(m));

    m = base;
    m.version ^= 1;
    FLOW_CHECK(both(m));
    m = base;
    m.inputs[0].prevout.index ^= 1;
    FLOW_CHECK(both(m));
    m = base;
    m.inputs[1].sequence ^= 1;
    FLOW_CHECK(both(m));
    m = base;
    std::swap(m.inputs[0], m.inputs[1]);
    FLOW_CHECK(both(m));
    m = base;
    m.outputs[1].amount ^= 1;
    FLOW_CHECK(both(m));
    m = base;
    m.outputs[1].program = Program{6, Hex("abcd")};
    FLOW_CHECK(both(m));
    m = base;
    m.locktime ^= uint64_t{1} << 63;
    FLOW_CHECK(both(m));

    // Transactions are equal when all their bytes are, witnesses included.
    m = base;
    m.inputs[0].witness.clear();
    FLOW_CHECK(Transaction{m}.GetTxid() == txid);
    FLOW_CHECK(!(Transaction{m} == Transaction{base}));
    FLOW_CHECK(Transaction{base} == Transaction{KnownTransaction()});
}

FLOW_TEST(transaction, ids)
{
    // Txids and wtxids are different types, and neither turns into the other
    // or into a uint256 unasked.
    static_assert(!std::is_convertible_v<Txid, Wtxid> && !std::is_convertible_v<Wtxid, Txid>);
    static_assert(!std::is_constructible_v<Txid, Wtxid> && !std::is_constructible_v<Txid, uint256>);
    static_assert(!std::is_convertible_v<Txid, uint256>);
    // They compare, print and serialize as the hash they hold.
    const uint256 low = uint256::FromHex("00" + std::string(62, 'f')).value();
    const uint256 high = uint256::FromHex("01" + std::string(62, '0')).value();
    FLOW_CHECK(Txid::FromUint256(low) < Txid::FromUint256(high));
    FLOW_CHECK_EQUAL(Txid::FromUint256(high).ToHex(), high.ToHex());
    FLOW_CHECK(Ser(Wtxid::FromUint256(high)) == Ser(high));
    FLOW_CHECK(Txid{}.IsNull() && !Txid::FromUint256(low).IsNull());

    // An outpoint is a txid and an index. The null one, which only a
    // coinbase spends, has no txid and the index 0xFFFFFFFF.
    FLOW_CHECK(Ser(OutPoint{Txid::FromUint256(high), 5}) == Concat({Ser(high), Hex("05000000")}));
    FLOW_CHECK(OutPoint{}.IsNull());
    FLOW_CHECK(!(OutPoint{Txid{}, 0}.IsNull()));
    FLOW_CHECK(!(OutPoint{Txid::FromUint256(low), OutPoint::NULL_INDEX}.IsNull()));
}

FLOW_TEST(transaction, coinbase)
{
    // A coinbase has exactly one input, and it spends the null outpoint:
    // 32 zero bytes and the index 0xFFFFFFFF on the wire.
    const Bytes input = Concat({Bytes(32, 0x00), Hex("ffffffff"), Hex("ffffffff")}); // outpoint, final sequence
    FLOW_CHECK(Ser(Coinbase().inputs[0]) == input);
    FLOW_CHECK(Unser<TxIn>(input).prevout.IsNull());
    FLOW_CHECK(Transaction{Coinbase()}.IsCoinbase());
    FLOW_CHECK(!Transaction{KnownTransaction()}.IsCoinbase());
    MutableTransaction m = Coinbase();
    m.inputs.push_back(KnownTransaction().inputs[0]);
    FLOW_CHECK(!Transaction{m}.IsCoinbase());
    m = Coinbase();
    m.inputs[0].prevout.index = 0;
    FLOW_CHECK(!Transaction{m}.IsCoinbase());
    m = Coinbase();
    m.inputs[0].prevout.txid = TxidFrom(1);
    FLOW_CHECK(!Transaction{m}.IsCoinbase());
    m = Coinbase();
    m.inputs.clear();
    FLOW_CHECK(!Transaction{m}.IsCoinbase());
}

FLOW_TEST(transaction, value_out)
{
    // The sum of the output amounts; an exception as soon as an amount or
    // the sum so far leaves 0 to MAX_MONEY.
    auto value_out = [](const std::vector<Amount>& amounts) {
        MutableTransaction m = KnownTransaction();
        m.outputs.clear();
        for (const Amount amount : amounts) m.outputs.push_back(TxOut{amount, Program{2, Hex("abcd")}});
        return Transaction{m}.GetValueOut();
    };
    constexpr Amount max = std::numeric_limits<Amount>::max();
    constexpr Amount min = std::numeric_limits<Amount>::min();
    FLOW_CHECK_EQUAL(Transaction{KnownTransaction()}.GetValueOut(), 50 * COIN + 1);
    FLOW_CHECK_EQUAL(value_out({}), Amount{0});
    FLOW_CHECK_EQUAL(value_out({MAX_MONEY}), MAX_MONEY);
    FLOW_CHECK_EQUAL(value_out({MAX_MONEY - 7, 7, 0}), MAX_MONEY);
    FLOW_CHECK_THROWS(value_out({-1}), std::runtime_error);
    FLOW_CHECK_THROWS(value_out({5, -1, 1}), std::runtime_error);
    FLOW_CHECK_THROWS(value_out({MAX_MONEY + 1}), std::runtime_error);
    FLOW_CHECK_THROWS(value_out({MAX_MONEY - 7, 8}), std::runtime_error);
    // Huge amounts are refused before they can overflow the sum.
    FLOW_CHECK_THROWS(value_out({MAX_MONEY, MAX_MONEY}), std::runtime_error);
    FLOW_CHECK_THROWS(value_out({max, max}), std::runtime_error);
    FLOW_CHECK_THROWS(value_out({1, min}), std::runtime_error);
}

FLOW_TEST(transaction, make_ref)
{
    // A TransactionRef made from a copy and one made from a moved
    // MutableTransaction hold the same transaction.
    MutableTransaction m = KnownTransaction();
    const TransactionRef copied = MakeTransactionRef(m);
    const TransactionRef moved = MakeTransactionRef(std::move(m));
    FLOW_CHECK(SameFields(*copied, KnownTransaction()) && SameFields(*moved, KnownTransaction()));
    FLOW_CHECK(copied->GetTxid() == moved->GetTxid() && copied->GetWtxid() == moved->GetWtxid());
    FLOW_CHECK(copied->GetWtxid() == KnownTransaction().GetWtxid());
}

FLOW_TEST(tx_check, constants)
{
    // The values of docs/SPEC.md, written out: the tests above use the
    // names, so they would not notice a change of value, which would be a
    // hard fork.
    FLOW_CHECK_EQUAL(COIN, Amount{100'000'000});
    FLOW_CHECK_EQUAL(MAX_MONEY, Amount{2'100'000'000'000'000});
    FLOW_CHECK_EQUAL(MAX_BLOCK_SIZE, size_t{128'000'000});
    FLOW_CHECK_EQUAL(MAX_COINBASE_DATA, size_t{100});
    FLOW_CHECK_EQUAL(Program::MIN_LENGTH, size_t{2});
    FLOW_CHECK_EQUAL(Program::MAX_LENGTH, size_t{64});
}

FLOW_TEST(tx_check, validation_state)
{
    TxValidationState state;
    FLOW_CHECK(state.IsValid() && !state.IsInvalid());
    FLOW_CHECK_EQUAL(state.ToString(), "valid");
    FLOW_CHECK(!state.Invalid("bad-thing"));
    FLOW_CHECK(state.IsInvalid() && !state.IsValid());
    FLOW_CHECK_EQUAL(state.GetRejectReason(), "bad-thing");
    FLOW_CHECK_EQUAL(state.ToString(), "bad-thing");
    state.Invalid("bad-other", "input 3");
    FLOW_CHECK_EQUAL(state.GetDebugMessage(), "input 3");
    FLOW_CHECK_EQUAL(state.ToString(), "bad-other, input 3");
}

FLOW_TEST(tx_check, valid_transactions)
{
    TxValidationState state;
    FLOW_CHECK(CheckTransaction(Transaction{KnownTransaction()}, state));
    FLOW_CHECK(state.IsValid());
    FLOW_CHECK_EQUAL(Reject(Coinbase()), "");
}

FLOW_TEST(tx_check, inputs)
{
    MutableTransaction m = KnownTransaction();
    m.inputs.clear();
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-vin-empty");
    m = KnownTransaction();
    m.outputs.clear();
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-vout-empty");

    // No outpoint spent twice, wherever the two inputs are and whatever else differs.
    const TxIn a = KnownTransaction().inputs[0];
    const TxIn b = KnownTransaction().inputs[1];
    TxIn a_again = a;
    a_again.sequence = 7;
    a_again.witness = {Hex("00")};
    TxIn a_next = a;
    a_next.prevout.index += 1;
    m = KnownTransaction();
    m.inputs = {a, b, a_again};
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-inputs-duplicate");
    m.inputs = {a_again, a};
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-inputs-duplicate");
    m.inputs = {a, b, a_next};
    FLOW_CHECK_EQUAL(Reject(m), "");

    // Only a coinbase spends the null outpoint. A null txid with another
    // index is an ordinary outpoint, which the chain will not have.
    const TxIn null_input;
    m.inputs = {a, null_input};
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-prevout-null");
    m.inputs = {null_input, a};
    FLOW_CHECK_EQUAL(Reject(m), "bad-txns-prevout-null");
    TxIn zero_txid;
    zero_txid.prevout.index = 0;
    m.inputs = {a, zero_txid};
    FLOW_CHECK_EQUAL(Reject(m), "");
}

FLOW_TEST(tx_check, amounts)
{
    auto with_amounts = [](const std::vector<Amount>& amounts) {
        MutableTransaction m = KnownTransaction();
        m.outputs.clear();
        for (const Amount amount : amounts) m.outputs.push_back(TxOut{amount, Program{0, Run(0x40, 32)}});
        return Reject(m);
    };
    constexpr Amount max = std::numeric_limits<Amount>::max();
    constexpr Amount min = std::numeric_limits<Amount>::min();
    FLOW_CHECK_EQUAL(with_amounts({0}), "");
    FLOW_CHECK_EQUAL(with_amounts({MAX_MONEY}), "");
    FLOW_CHECK_EQUAL(with_amounts({MAX_MONEY - 5, 5}), "");
    FLOW_CHECK_EQUAL(with_amounts({-1}), "bad-txns-vout-negative");
    FLOW_CHECK_EQUAL(with_amounts({1, -1}), "bad-txns-vout-negative");
    FLOW_CHECK_EQUAL(with_amounts({min}), "bad-txns-vout-negative");
    FLOW_CHECK_EQUAL(with_amounts({MAX_MONEY + 1}), "bad-txns-vout-toolarge");
    FLOW_CHECK_EQUAL(with_amounts({max}), "bad-txns-vout-toolarge");
    FLOW_CHECK_EQUAL(with_amounts({MAX_MONEY - 5, 6}), "bad-txns-txouttotal-toolarge");
    FLOW_CHECK_EQUAL(with_amounts({MAX_MONEY, MAX_MONEY}), "bad-txns-txouttotal-toolarge");
}

FLOW_TEST(tx_check, program_lengths)
{
    // v0 and v1 programs are 32 bytes; other versions take any valid length.
    auto with_program = [](uint8_t version, size_t length) {
        MutableTransaction m = KnownTransaction();
        m.outputs[1].program = Program{version, Run(0x40, length)};
        return Reject(m);
    };
    for (const uint8_t version : {uint8_t{0}, uint8_t{1}}) {
        FLOW_CHECK_EQUAL(with_program(version, 32), "");
        for (const size_t length : {size_t{2}, size_t{31}, size_t{33}, size_t{64}}) {
            FLOW_CHECK_EQUAL(with_program(version, length), "bad-txns-program-length");
        }
    }
    for (const uint8_t version : {uint8_t{2}, uint8_t{16}, uint8_t{255}}) {
        for (const size_t length : {size_t{2}, size_t{31}, size_t{32}, size_t{64}}) {
            FLOW_CHECK_EQUAL(with_program(version, length), "");
        }
    }
    // A coinbase's outputs follow the rule too.
    MutableTransaction cb = Coinbase();
    cb.outputs[0].program = Program{0, Run(0x40, 33)};
    FLOW_CHECK_EQUAL(Reject(cb), "bad-txns-program-length");
}

FLOW_TEST(tx_check, coinbase)
{
    // A coinbase input waits for nothing, and its witness is at most one
    // item of miner data, 1 to MAX_COINBASE_DATA bytes.
    MutableTransaction m = Coinbase();
    m.inputs[0].sequence = TxIn::SEQUENCE_FINAL - 1;
    FLOW_CHECK_EQUAL(Reject(m), "bad-cb-sequence");
    m.inputs[0].sequence = 0;
    FLOW_CHECK_EQUAL(Reject(m), "bad-cb-sequence");

    auto with_witness = [](Witness witness) {
        MutableTransaction cb = Coinbase();
        cb.inputs[0].witness = std::move(witness);
        return Reject(cb);
    };
    FLOW_CHECK_EQUAL(with_witness({}), "");
    FLOW_CHECK_EQUAL(with_witness({Bytes(1, 0x01)}), "");
    FLOW_CHECK_EQUAL(with_witness({Bytes(MAX_COINBASE_DATA, 0x01)}), "");
    FLOW_CHECK_EQUAL(with_witness({Bytes(MAX_COINBASE_DATA + 1, 0x01)}), "bad-cb-witness");
    FLOW_CHECK_EQUAL(with_witness({Bytes{}}), "bad-cb-witness");
    FLOW_CHECK_EQUAL(with_witness({Bytes(1, 0x01), Bytes(1, 0x02)}), "bad-cb-witness");
    FLOW_CHECK_EQUAL(with_witness({Bytes{}, Bytes{}}), "bad-cb-witness");
}

FLOW_TEST(tx_check, size_limit)
{
    // A transaction may fill a block, MAX_BLOCK_SIZE bytes with its
    // witnesses, and not a byte more. Four witness items of about 32 MB do.
    auto of_size = [](size_t size) {
        MutableTransaction m = KnownTransaction();
        m.inputs[0].witness.assign(4, Bytes(32'000'000, 0x00));
        const size_t excess = GetSerializeSize(m) - size;
        m.inputs[0].witness[3].resize(32'000'000 - excess);
        return m;
    };
    {
        MutableTransaction m = of_size(MAX_BLOCK_SIZE);
        FLOW_CHECK_EQUAL(GetSerializeSize(m), MAX_BLOCK_SIZE);
        FLOW_CHECK_EQUAL(Reject(std::move(m)), "");
    }
    {
        MutableTransaction m = of_size(MAX_BLOCK_SIZE + 1);
        FLOW_CHECK_EQUAL(GetSerializeSize(m), MAX_BLOCK_SIZE + 1);
        FLOW_CHECK_EQUAL(Reject(std::move(m)), "bad-txns-oversize");
    }
}
