// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <script/witness.h>

#include <crypto/sha3.h>
#include <crypto/slhdsa/slhdsa.h>
#include <hash.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>

namespace flow {
namespace {

namespace slhdsa = crypto::slhdsa;

const crypto::CSHAKE256& SighashHasher()
{
    static const crypto::CSHAKE256 hasher{"FLC/sighash"};
    return hasher;
}

} // namespace

uint256 SignatureHash(const Txid& txid, std::span<const TxOut> spent_outputs)
{
    HashWriter writer{SighashHasher()};
    writer << txid;
    for (const TxOut& output : spent_outputs) writer << output;
    return writer.GetHash();
}

std::string_view WitnessErrorString(WitnessError error)
{
    switch (error) {
    case WitnessError::OK: return "";
    case WitnessError::PROGRAM: return "bad-witness-program";
    case WitnessError::STACK_SIZE: return "bad-witness-stack-size";
    case WitnessError::SIGNATURE_SIZE: return "bad-witness-signature-size";
    case WitnessError::SIGNATURE: return "bad-witness-signature";
    }
    assert(false);
    return "";
}

PrecomputedTransactionData::PrecomputedTransactionData(const Transaction& tx, std::span<const TxOut> spent_outputs)
    : sighash{SignatureHash(tx.GetTxid(), spent_outputs)}, carries_signature(tx.inputs.size(), false)
{
    assert(spent_outputs.size() == tx.inputs.size());

    // The inputs that spend v0 outputs, sorted by key and, for each key, by
    // position, so that the first input of each key is the first of its run.
    // Sorting costs O(n log n) where comparing every pair of inputs would
    // cost O(n^2), and a block can hold millions of inputs.
    std::vector<size_t> v0_inputs;
    for (size_t i = 0; i < spent_outputs.size(); ++i) {
        if (spent_outputs[i].program.version() == 0) v0_inputs.push_back(i);
    }
    const auto key = [&](size_t input) { return spent_outputs[input].program.bytes(); };
    std::ranges::stable_sort(v0_inputs, [&](size_t a, size_t b) {
        return std::ranges::lexicographical_compare(key(a), key(b));
    });
    for (size_t k = 0; k < v0_inputs.size(); ++k) {
        carries_signature[v0_inputs[k]] = k == 0 || !std::ranges::equal(key(v0_inputs[k - 1]), key(v0_inputs[k]));
    }
}

WitnessError VerifyWitness(const Transaction& tx, size_t index, const TxOut& spent,
                           const PrecomputedTransactionData& txdata)
{
    const Witness& witness = tx.inputs[index].witness;
    const Program& program = spent.program;
    switch (program.version()) {
    case 0: {
        // No transaction can create such an output, but one handed to this
        // function must still not pass.
        if (program.size() != slhdsa::PUBLIC_KEY_SIZE) return WitnessError::PROGRAM;
        if (!txdata.carries_signature[index]) return witness.empty() ? WitnessError::OK : WitnessError::STACK_SIZE;
        if (witness.size() != 1) return WitnessError::STACK_SIZE;
        const std::vector<uint8_t>& signature = witness[0];
        if (signature.size() != slhdsa::SIGNATURE_SIZE) return WitnessError::SIGNATURE_SIZE;
        const std::span<const uint8_t, slhdsa::PUBLIC_KEY_SIZE> key{program.bytes().first<slhdsa::PUBLIC_KEY_SIZE>()};
        if (!slhdsa::Verify(signature, txdata.sighash, StringBytes(SIGNATURE_CONTEXT), key)) {
            return WitnessError::SIGNATURE;
        }
        return WitnessError::OK;
    }
    case 1:
        // The script language that v1 script hashes commit to is not
        // specified yet (doc/SPEC.md, section 3.2).
        return WitnessError::PROGRAM;
    default:
        // Anyone can spend an output of another version until a soft fork
        // gives the version a meaning.
        return WitnessError::OK;
    }
}

} // namespace flow
