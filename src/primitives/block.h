// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Blocks (doc/SPEC.md, section 3.1): an 88-byte header, whose hash is both
// the block's identity and its proof of work, and the transactions, the
// coinbase first.

#ifndef FLOWCOIN_PRIMITIVES_BLOCK_H
#define FLOWCOIN_PRIMITIVES_BLOCK_H

#include <primitives/transaction.h>
#include <serialize.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace flow {

struct BlockHeader {
    /** The serialized size: one cSHAKE256 block, so a nonce costs one permutation. */
    static constexpr size_t SIZE{88};

    uint32_t version{0};
    uint256 prev_hash;
    /** Commits to the transactions, witnesses included (consensus/merkle.h). */
    uint256 merkle_root;
    /** Seconds since 1970, unsigned, with no year-2106 limit. */
    uint64_t time{0};
    /** The target, in the compact encoding (arith_uint256::SetCompact). */
    uint32_t bits{0};
    uint64_t nonce{0};

    /** cSHAKE256(S = "FLC/pow") of the header: the block hash, which is also its proof of work. */
    uint256 GetHash() const;

    friend bool operator==(const BlockHeader&, const BlockHeader&) = default;

    SERIALIZE_METHODS(BlockHeader, obj)
    {
        READWRITE(obj.version, obj.prev_hash, obj.merkle_root, obj.time, obj.bits, obj.nonce);
    }
};

struct Block {
    BlockHeader header;
    /** The coinbase first. */
    std::vector<TransactionRef> transactions;

    SERIALIZE_METHODS(Block, obj) { READWRITE(obj.header, obj.transactions); }
    /** The same from memory, but with the transactions hashed together: UnserializeTransactions. */
    void Unserialize(SpanReader& s);
};

} // namespace flow

#endif // FLOWCOIN_PRIMITIVES_BLOCK_H
