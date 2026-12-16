// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Witness tests (script/witness.h, consensus/tx_verify.h): the sighash
// spelled out byte by byte and hashed with an independent cSHAKE256;
// signatures made with the SLH-DSA library under each rule of the layout
// and with every part of what they sign changed; and which inputs carry a
// signature, against a comparison of every pair of inputs.

#include <test/util/framework.h>
#include <test/util/primitives.h>
#include <test/util/random.h>

#include <consensus/amount.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <crypto/slhdsa/slhdsa.h>
#include <primitives/transaction.h>
#include <script/witness.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace flow;
using namespace flow::test;

namespace {

namespace slhdsa = crypto::slhdsa;

/** An SLH-DSA key pair from fixed seeds. */
struct Key {
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> secret{};
    std::array<uint8_t, slhdsa::PUBLIC_KEY_SIZE> pub{};

    explicit Key(uint8_t first)
    {
        const Bytes seeds = Run(first, slhdsa::SEED_SIZE);
        slhdsa::KeyGenFromSeeds(std::span<const uint8_t, slhdsa::SEED_SIZE>{seeds}, secret, pub);
    }

    /** The v0 program that locks an output to this key. */
    Program Locks() const { return Program{0, pub}; }

    /**
     * A deterministic signature of message. The context is spelled out
     * here, not taken from SIGNATURE_CONTEXT, so that the tests would see
     * the constant change.
     */
    Bytes Sign(const uint256& message, std::string_view context = "FLC/tx/v1") const
    {
        Bytes signature(slhdsa::SIGNATURE_SIZE);
        const bool signed_ok = slhdsa::Sign(std::span<uint8_t, slhdsa::SIGNATURE_SIZE>{signature}, message,
                                            StringBytes(context), secret, {});
        assert(signed_ok);
        return signature;
    }
};

const Key& KeyA()
{
    static const Key key{0x01};
    return key;
}

const Key& KeyB()
{
    static const Key key{0x40};
    return key;
}

/** A transaction and the outputs its inputs spend. */
struct Spend {
    MutableTransaction tx;
    std::vector<TxOut> spent;
};

/**
 * Five inputs that spend outputs locked to A, B, A, a v5 program and A, in
 * that order: inputs 0 and 1 carry the signatures of A and B, inputs 2 and
 * 4 carry nothing, and input 3 anything.
 */
struct SignedSpend {
    Spend spend;
    Bytes sig_a;
    Bytes sig_b;
    /** A's signature of the same sighash under the context "FLC/tx/v2". */
    Bytes sig_a_other_context;
};

const SignedSpend& Signed()
{
    static const SignedSpend result = [] {
        SignedSpend s;
        s.spend.spent = {TxOut{3 * COIN, KeyA().Locks()}, TxOut{COIN / 2, KeyB().Locks()}, TxOut{7, KeyA().Locks()},
                         TxOut{COIN, Program{5, Run(0x90, 20)}}, TxOut{MAX_MONEY / 4, KeyA().Locks()}};
        s.spend.tx.inputs.resize(5);
        for (size_t i = 0; i < 5; ++i) {
            s.spend.tx.inputs[i].prevout = OutPoint{TxidFrom(static_cast<uint8_t>(0x10 * i)), static_cast<uint32_t>(i)};
        }
        s.spend.tx.outputs = {TxOut{4 * COIN, Program{0, Run(0xc0, 32)}}};

        const uint256 sighash = SignatureHash(s.spend.tx.GetTxid(), s.spend.spent);
        s.sig_a = KeyA().Sign(sighash);
        s.sig_b = KeyB().Sign(sighash);
        s.sig_a_other_context = KeyA().Sign(sighash, "FLC/tx/v2");
        s.spend.tx.inputs[0].witness = {s.sig_a};
        s.spend.tx.inputs[1].witness = {s.sig_b};
        s.spend.tx.inputs[3].witness = {Hex("51")};
        return s;
    }();
    return result;
}

struct Outcome {
    std::string reason;
    std::string debug;
    friend bool operator==(const Outcome&, const Outcome&) = default;
};

const Outcome VALID{};

Outcome Fails(std::string reason, size_t input) { return {std::move(reason), "input " + std::to_string(input)}; }

Outcome Check(const MutableTransaction& tx, const std::vector<TxOut>& spent)
{
    TxValidationState state;
    const bool valid = CheckInputWitnesses(Transaction{tx}, spent, state);
    if (valid != state.IsValid()) return {"result and state disagree", ""};
    if (valid) return VALID;
    if (state.GetResult() != TxValidationResult::TX_CONSENSUS) return {"not TX_CONSENSUS", ""};
    return {state.GetRejectReason(), state.GetDebugMessage()};
}

/** The signed spend with the witness of one input replaced. */
Outcome CheckWith(size_t input, Witness witness)
{
    MutableTransaction tx = Signed().spend.tx;
    tx.inputs[input].witness = std::move(witness);
    return Check(tx, Signed().spend.spent);
}

} // namespace

FLOW_TEST(witness, sighash)
{
    // The known transaction of transaction_tests.cpp, spending a v0 and a v9 output.
    const std::vector<TxOut> spent{TxOut{7 * COIN + 1, Program{0, Run(0x60, 32)}},
                                   TxOut{MAX_MONEY, Program{9, Hex("0102")}}};
    const Bytes message = Concat({
        Hex("3d2d92b2a564d2e4231d9ae8ec54bb37223cc255801eba800eea6152604d18fc"), // the txid
        Hex("0127b92900000000"), Hex("00"), Hex("20"), Run(0x60, 32),           // 7.00000001 FLC, v0, 32 bytes
        Hex("0040075af0750700"), Hex("09"), Hex("02"), Hex("0102"),             // 21,000,000 FLC, v9, 2 bytes
    });
    const Txid txid = KnownTransaction().GetTxid();
    const uint256 sighash = SignatureHash(txid, spent);
    FLOW_CHECK(sighash == CShake("FLC/sighash", message));

    // The witnesses are not part of it; every other field is, through the txid.
    MutableTransaction tx = KnownTransaction();
    tx.inputs[0].witness.clear();
    tx.inputs[1].witness = {Bytes(slhdsa::SIGNATURE_SIZE, 0x5a)};
    FLOW_CHECK(SignatureHash(tx.GetTxid(), spent) == sighash);
    tx.locktime ^= 1;
    FLOW_CHECK(SignatureHash(tx.GetTxid(), spent) != sighash);

    // Every spent amount, every part of every spent program, and their order.
    std::vector<std::vector<TxOut>> others(6, spent);
    others[0][0].amount += 1;
    others[1][1].amount -= 1;
    others[2][1].program = Program{8, Hex("0102")};
    others[3][1].program = Program{9, Hex("0103")};
    others[4][1].program = Program{9, Hex("010200")};
    others[5] = {spent[1], spent[0]};
    for (const std::vector<TxOut>& other : others) FLOW_CHECK(SignatureHash(txid, other) != sighash);
    FLOW_CHECK(SignatureHash(txid, std::span{spent}.first(1)) != sighash);
}

FLOW_TEST(witness, signatures)
{
    const SignedSpend& s = Signed();
    FLOW_CHECK(Check(s.spend.tx, s.spend.spent) == VALID);

    // The first input of each key carries its signature; the checks of the
    // inputs need nothing from each other but the data computed once.
    const Transaction tx{s.spend.tx};
    const PrecomputedTransactionData txdata{tx, s.spend.spent};
    FLOW_CHECK(txdata.sighash == SignatureHash(tx.GetTxid(), s.spend.spent));
    FLOW_CHECK(txdata.carries_signature == (std::vector<bool>{true, true, false, false, false}));
    // In reverse order, since no check depends on an earlier one.
    for (size_t i = 5; i-- > 0;) FLOW_CHECK(VerifyWitness(tx, i, s.spend.spent[i], txdata) == WitnessError::OK);

    // Each is a plain SLH-DSA signature of the sighash with the context "FLC/tx/v1".
    FLOW_CHECK(slhdsa::Verify(s.sig_a, txdata.sighash, StringBytes("FLC/tx/v1"), KeyA().pub));
    FLOW_CHECK(slhdsa::Verify(s.sig_b, txdata.sighash, StringBytes("FLC/tx/v1"), KeyB().pub));
    FLOW_CHECK(WitnessErrorString(WitnessError::OK).empty());
}

FLOW_TEST(witness, stack_layout)
{
    const SignedSpend& s = Signed();

    // The first input of a key holds one item, no fewer and no more.
    FLOW_CHECK(CheckWith(0, {}) == Fails("bad-witness-stack-size", 0));
    FLOW_CHECK(CheckWith(0, {s.sig_a, s.sig_a}) == Fails("bad-witness-stack-size", 0));
    FLOW_CHECK(CheckWith(0, {s.sig_a, Bytes{}}) == Fails("bad-witness-stack-size", 0));
    FLOW_CHECK(CheckWith(1, {}) == Fails("bad-witness-stack-size", 1));

    // The later inputs of a key hold nothing: not its signature again, not
    // an empty item.
    FLOW_CHECK(CheckWith(2, {s.sig_a}) == Fails("bad-witness-stack-size", 2));
    FLOW_CHECK(CheckWith(2, {Bytes{}}) == Fails("bad-witness-stack-size", 2));
    FLOW_CHECK(CheckWith(4, {s.sig_a}) == Fails("bad-witness-stack-size", 4));

    // The signature belongs to the first input of its key, not a later one.
    MutableTransaction moved = s.spend.tx;
    moved.inputs[0].witness.clear();
    moved.inputs[2].witness = {s.sig_a};
    FLOW_CHECK(Check(moved, s.spend.spent) == Fails("bad-witness-stack-size", 0));

    // The first failure is the one reported.
    MutableTransaction twice = s.spend.tx;
    twice.inputs[4].witness = {s.sig_a};
    twice.inputs[1].witness.clear();
    FLOW_CHECK(Check(twice, s.spend.spent) == Fails("bad-witness-stack-size", 1));
}

FLOW_TEST(witness, signature_checks)
{
    const SignedSpend& s = Signed();

    // An item of any other size is not a signature.
    FLOW_CHECK(CheckWith(0, {Bytes(s.sig_a.begin(), s.sig_a.end() - 1)}) == Fails("bad-witness-signature-size", 0));
    Bytes longer = s.sig_a;
    longer.push_back(0);
    FLOW_CHECK(CheckWith(0, {longer}) == Fails("bad-witness-signature-size", 0));
    FLOW_CHECK(CheckWith(0, {Bytes{}}) == Fails("bad-witness-signature-size", 0));

    // One bit changed anywhere: in the randomizer, the FORS signature, the
    // hypertree signature.
    for (size_t position : {size_t{0}, size_t{15}, size_t{16}, size_t{3000}, slhdsa::SIGNATURE_SIZE - 1}) {
        Bytes damaged = s.sig_a;
        damaged[position] ^= 0x80;
        FLOW_CHECK(CheckWith(0, {damaged}) == Fails("bad-witness-signature", 0));
    }

    // The other key's signature, and a signature under another context.
    FLOW_CHECK(CheckWith(0, {s.sig_b}) == Fails("bad-witness-signature", 0));
    FLOW_CHECK(CheckWith(1, {s.sig_a}) == Fails("bad-witness-signature", 1));
    FLOW_CHECK(CheckWith(0, {s.sig_a_other_context}) == Fails("bad-witness-signature", 0));
}

FLOW_TEST(witness, signatures_commit_to_everything)
{
    const SignedSpend& s = Signed();

    // Every spent amount, a key's or not.
    for (size_t i = 0; i < 5; ++i) {
        std::vector<TxOut> spent = s.spend.spent;
        spent[i].amount += 1;
        FLOW_CHECK(Check(s.spend.tx, spent) == Fails("bad-witness-signature", 0));
    }
    // Every spent program, the v5 one included.
    for (const Program& program : {Program{5, Run(0x91, 20)}, Program{6, Run(0x90, 20)}, Program{5, Run(0x90, 21)}}) {
        std::vector<TxOut> spent = s.spend.spent;
        spent[3].program = program;
        FLOW_CHECK(Check(s.spend.tx, spent) == Fails("bad-witness-signature", 0));
    }
    std::vector<TxOut> spent = s.spend.spent;
    spent[4].program = KeyB().Locks();
    FLOW_CHECK(Check(s.spend.tx, spent) == Fails("bad-witness-signature", 0));

    // Every field of the transaction but the witnesses.
    for (size_t field = 0; field < 5; ++field) {
        MutableTransaction tx = s.spend.tx;
        switch (field) {
        case 0: tx.version = 2; break;
        case 1: tx.inputs[4].prevout.index ^= 1; break;
        case 2: tx.inputs[4].sequence = 0; break;
        case 3: tx.outputs[0].amount -= 1; break;
        case 4: tx.locktime = 1; break;
        }
        FLOW_CHECK(Check(tx, s.spend.spent) == Fails("bad-witness-signature", 0));
    }
}

FLOW_TEST(witness, program_versions)
{
    MutableTransaction tx;
    tx.inputs.resize(1);
    tx.inputs[0].prevout = OutPoint{TxidFrom(0x10), 0};
    tx.outputs = {TxOut{COIN, Program{0, Run(0xc0, 32)}}};
    auto spending = [](const Program& program) { return std::vector<TxOut>{TxOut{2 * COIN, program}}; };

    const std::vector<Witness> witnesses{Witness{}, Witness{Bytes{}}, Witness{Signed().sig_a},
                                         Witness{Hex("51"), Bytes(10'000, 0xff)}};
    for (const Witness& witness : witnesses) {
        tx.inputs[0].witness = witness;
        // A v1 output cannot be spent until the script language is specified.
        FLOW_CHECK(Check(tx, spending(Program{1, Run(0x20, 32)})) == Fails("bad-witness-program", 0));
        // Any witness spends an output of a version from 2 to 255.
        for (uint8_t version : {2, 3, 16, 128, 255}) {
            FLOW_CHECK(Check(tx, spending(Program{version, Run(0x20, 32)})) == VALID);
            FLOW_CHECK(Check(tx, spending(Program{version, Hex("0000")})) == VALID);
        }
        // A v0 program of another length, which no transaction can create,
        // cannot be spent either.
        for (size_t length : {2, 31, 33, 64}) {
            FLOW_CHECK(Check(tx, spending(Program{0, Run(0x20, length)})) == Fails("bad-witness-program", 0));
        }
    }
}

FLOW_TEST(witness, carries_signature)
{
    // Keys that differ only in their last or first byte, programs of other
    // lengths that share their bytes, and the same bytes under other versions.
    std::vector<Program> programs;
    for (uint8_t last : {0x00, 0x01, 0xff}) {
        Bytes key = Run(0x30, 32);
        key[31] = last;
        programs.push_back(Program{0, key});
    }
    Bytes key = Run(0x30, 32);
    key[0] = 0x00;
    programs.push_back(Program{0, key});
    programs.push_back(Program{0, Run(0x30, 31)});
    programs.push_back(Program{0, Run(0x30, 33)});
    programs.push_back(Program{1, Run(0x30, 32)});
    programs.push_back(Program{5, Run(0x30, 32)});

    TestRng rng{"witness carries signature"};
    for (int round = 0; round < 50; ++round) {
        const size_t count = 1 + rng.Below(300);
        MutableTransaction tx;
        tx.inputs.resize(count);
        std::vector<TxOut> spent;
        for (size_t i = 0; i < count; ++i) {
            tx.inputs[i].prevout = OutPoint{TxidFrom(0x01), static_cast<uint32_t>(i)};
            spent.push_back(TxOut{1, programs[rng.Below(programs.size())]});
        }
        tx.outputs = {TxOut{1, Program{0, Run(0xc0, 32)}}};

        const PrecomputedTransactionData txdata{Transaction{tx}, spent};
        FLOW_CHECK_EQUAL(txdata.carries_signature.size(), count);
        for (size_t i = 0; i < count; ++i) {
            bool expected = spent[i].program.version() == 0;
            for (size_t j = 0; j < i && expected; ++j) expected = !(spent[j].program == spent[i].program);
            FLOW_CHECK_EQUAL(txdata.carries_signature[i], expected);
        }
    }
}
