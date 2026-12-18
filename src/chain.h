// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The block index (doc/SPEC.md, sections 3.6 and 4), after Bitcoin Core's
// CBlockIndex: what the rules that need the chain know of a block and its
// ancestors, without the transactions, and where the block is on disk; and
// a chain of its blocks by height, after Core's CChain.

#ifndef FLOWCOIN_CHAIN_H
#define FLOWCOIN_CHAIN_H

#include <arith_uint256.h>
#include <clientversion.h>
#include <flatfile.h>
#include <kernel/cs_main.h>
#include <primitives/block.h>
#include <serialize.h>
#include <sync.h>
#include <threadsafety.h>
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace flow {

/** How far past the node's clock a block's time may be, in seconds. */
constexpr uint64_t MAX_FUTURE_BLOCK_TIME{2 * 60 * 60};

/**
 * How far a block is validated, and what of it is on disk, with Bitcoin
 * Core's values, which the block index database holds. Bitcoin Core's
 * BLOCK_OPT_WITNESS (128) has no use where every block has its witnesses,
 * and is left out.
 */
enum BlockStatus : uint32_t {
    /** Unused. */
    BLOCK_VALID_UNKNOWN = 0,
    /** Reserved: Bitcoin Core's former BLOCK_VALID_HEADER. */
    BLOCK_VALID_RESERVED = 1,
    /** All parents found, and its header follows the rules given them. */
    BLOCK_VALID_TREE = 2,
    /** Its transactions follow the rules alone; the block's transactions
     *  are counted. */
    BLOCK_VALID_TRANSACTIONS = 3,
    /** Its outputs do not overspend, no double spends, coinbase ok, and so
     *  on, given its parents. */
    BLOCK_VALID_CHAIN = 4,
    /** Its witnesses are verified too. */
    BLOCK_VALID_SCRIPTS = 5,
    /** The validity level, one of the six above. */
    BLOCK_VALID_MASK = 7,

    /** The block is in a block file. */
    BLOCK_HAVE_DATA = 8,
    /** Its undo data is in an undo file. */
    BLOCK_HAVE_UNDO = 16,
    BLOCK_HAVE_MASK = BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO,

    /** It failed validation, or descends from a block that did: as Bitcoin
     *  Core now does, a failure marks every descendant too. */
    BLOCK_FAILED_VALID = 32,
    /** Unused: Bitcoin Core once marked a failed block's descendants with
     *  it, and a load reads it as BLOCK_FAILED_VALID, as Core's does. */
    BLOCK_FAILED_CHILD = 64,
};

/** The sequence ids of blocks loaded from disk, after Bitcoin Core's: those
 *  of the chain the node followed when it stopped get the first, which sorts
 *  ahead of every other block of the same work, and every other block the
 *  second. A block whose transactions, and every ancestor's, are counted
 *  while the node runs gets the next of an increasing count from 2. */
inline constexpr int32_t SEQ_ID_BEST_CHAIN_FROM_DISK{0};
inline constexpr int32_t SEQ_ID_INIT_FROM_DISK{1};

/**
 * A block in the tree of known headers. Each links to its parent and, for
 * GetAncestor, to an earlier ancestor (Bitcoin Core's skip list), so that
 * any ancestor is reached in O(log n) steps.
 */
class BlockIndex
{
public:
    /** The number of blocks whose median time a new block's time must exceed. */
    static constexpr int MEDIAN_TIME_SPAN{11};

    /** The parent, or null for the genesis block. */
    BlockIndex* pprev{nullptr};
    /** An earlier ancestor; BuildSkip sets it. */
    BlockIndex* pskip{nullptr};
    /** The number of blocks before this one: 0 for the genesis block. */
    int height{0};
    /** The work of the chain up to and including this block. */
    arith_uint256 chain_work;

    /** The block's hash, the key it is kept under; null until it is kept. */
    const uint256* phash_block{nullptr};
    /** The BlockStatus flags. */
    uint32_t status GUARDED_BY(cs_main){BLOCK_VALID_UNKNOWN};
    /** The block and undo files and the positions of its data in them,
     *  with BLOCK_HAVE_DATA and BLOCK_HAVE_UNDO. */
    int file GUARDED_BY(cs_main){0};
    uint32_t data_pos GUARDED_BY(cs_main){0};
    uint32_t undo_pos GUARDED_BY(cs_main){0};
    /** The number of transactions in the block, once
     *  BLOCK_VALID_TRANSACTIONS is reached; 0 before. */
    uint32_t tx_count GUARDED_BY(cs_main){0};
    /** The number of transactions in the chain up to and including this
     *  block, once this block and every ancestor have theirs counted; 0
     *  before. */
    uint64_t chain_tx_count GUARDED_BY(cs_main){0};
    /** The latest time of a block in the chain up to and including this one. */
    uint64_t time_max{0};
    /** In memory only, after Bitcoin Core's nSequenceId: the order in which
     *  blocks could first be connected, their transactions and every
     *  ancestor's counted, which decides between blocks of the same work:
     *  the earlier wins. A block gets it with its data, not with its header,
     *  so that a miner gains nothing by holding a block back while it sends
     *  the header. See SEQ_ID_INIT_FROM_DISK. */
    int32_t sequence_id{SEQ_ID_INIT_FROM_DISK};

    // The header's fields; its prev_hash is the parent's hash.
    uint32_t version{0};
    uint256 merkle_root;
    uint64_t time{0};
    uint32_t bits{0};
    uint64_t nonce{0};

    BlockIndex() = default;
    explicit BlockIndex(const BlockHeader& header);

    /** The block's hash; the block must be kept, phash_block set. */
    const uint256& GetBlockHash() const;
    /** The block's header, its prev_hash from the parent's hash. */
    BlockHeader GetBlockHeader() const;

    /** Where the block is in the block files, or a null position. */
    FlatFilePos GetBlockPos() const noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Where its undo data is in the undo files, or a null position. */
    FlatFilePos GetUndoPos() const noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Whether the block reached the validity level up_to, one of the
     *  BLOCK_VALID_ levels, and did not fail. */
    bool IsValid(BlockStatus up_to = BLOCK_VALID_TRANSACTIONS) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Raise the validity level to up_to, unless the block failed or is
     *  there already; whether it changed. */
    bool RaiseValidity(BlockStatus up_to) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Whether the chain's transactions are counted up to this block: its
     *  own and every ancestor's are, after Bitcoin Core's HaveNumChainTxs. */
    bool HaveNumChainTxs() const noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return chain_tx_count != 0; }

    /**
     * The median of the times of this block and the MEDIAN_TIME_SPAN - 1
     * blocks before it, or of all blocks back to the genesis block if
     * there are fewer: of an even count, the later of the two middle ones.
     */
    uint64_t GetMedianTimePast() const;

    /** Set pskip, once pprev and height are set and pprev's own pskip is. */
    void BuildSkip();

    /** The ancestor at the height, this block itself included, or null if there is none. */
    BlockIndex* GetAncestor(int ancestor_height);
    const BlockIndex* GetAncestor(int ancestor_height) const;
};

/**
 * A BlockIndex as the block index database holds it, after Bitcoin Core's
 * CDiskBlockIndex: the parent by its hash. Its record is, as in Bitcoin Core,
 * the client's version, the height, the status and the transaction count as
 * varints; the file when the block or its undo data is on disk, the block's
 * position when it is, and the undo data's when it is, as varints; and the
 * header. The version is that of the client that wrote the record, and a
 * read keeps it in record_version, unchecked.
 */
class DiskBlockIndex : public BlockIndex
{
public:
    uint256 hash_prev;
    int record_version{CLIENT_VERSION};

    DiskBlockIndex() = default;
    /** index, with hash_prev from its parent; record_version is this client's. */
    explicit DiskBlockIndex(const BlockIndex& index);

    /** The hash of the header the record holds. */
    uint256 ConstructBlockHash() const;

    SERIALIZE_METHODS(DiskBlockIndex, obj)
    {
        LOCK(cs_main);
        READWRITE(VARINT(obj.record_version), VARINT(obj.height), VARINT(obj.status), VARINT(obj.tx_count));
        if ((obj.status & BLOCK_HAVE_MASK) != 0) READWRITE(VARINT(obj.file));
        if ((obj.status & BLOCK_HAVE_DATA) != 0) READWRITE(VARINT(obj.data_pos));
        if ((obj.status & BLOCK_HAVE_UNDO) != 0) READWRITE(VARINT(obj.undo_pos));
        READWRITE(obj.version, obj.hash_prev, obj.merkle_root, obj.time, obj.bits, obj.nonce);
    }
};

/**
 * The work of a block: the expected number of hashes to meet its target,
 * 2^256 / (target + 1), rounded down. 0 if its bits encode no valid target.
 */
arith_uint256 GetBlockProof(const BlockIndex& block);

/**
 * The last block that a and b both are or descend from, after Bitcoin Core's
 * LastCommonAncestor; null if there is none, which never happens to two
 * blocks of one block index, all descending from the genesis block.
 */
const BlockIndex* LastCommonAncestor(const BlockIndex& a, const BlockIndex& b);

/**
 * The blocks of a chain from the genesis block up to its tip, by height,
 * after Bitcoin Core's CChain, so that the block at a height, and whether a
 * block is in the chain, take one look-up. The chain a node follows is one.
 */
class Chain
{
public:
    Chain() = default;
    Chain(const Chain&) = delete;
    Chain& operator=(const Chain&) = delete;

    /** The genesis block, or null if the chain is empty. */
    BlockIndex* Genesis() const { return m_chain.empty() ? nullptr : m_chain.front(); }

    /** The tip, or null if the chain is empty. */
    BlockIndex* Tip() const { return m_chain.empty() ? nullptr : m_chain.back(); }

    /** The block at the height, or null if the chain has none there. */
    BlockIndex* operator[](int height) const
    {
        if (height < 0 || height >= static_cast<int>(m_chain.size())) return nullptr;
        return m_chain[height];
    }

    /** Whether the block is in the chain. */
    bool Contains(const BlockIndex& block) const { return (*this)[block.height] == &block; }

    /** The block after block in the chain, or null if block is the tip or
     *  not in the chain. */
    BlockIndex* Next(const BlockIndex& block) const { return Contains(block) ? (*this)[block.height + 1] : nullptr; }

    /** The tip's height, or -1 if the chain is empty. */
    int Height() const { return static_cast<int>(m_chain.size()) - 1; }

    /** Make block the tip, with its ancestors below it. */
    void SetTip(BlockIndex& block);

    /** The last block of the chain that block is or descends from, where a
     *  chain with block as its tip would leave this one; null if block is
     *  null or has no ancestor in the chain. */
    const BlockIndex* FindFork(const BlockIndex* block) const;

private:
    std::vector<BlockIndex*> m_chain;
};

} // namespace flow

#endif // FLOWCOIN_CHAIN_H
