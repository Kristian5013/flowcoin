// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// The block files and the block index database, after Bitcoin Core's
// node/blockstorage.h (doc/SPEC.md, section 4): blocks appended to
// blocks/blkNNNNN.dat as they arrive, and the undo data of each block, as it
// is connected, to the revNNNNN.dat of the same number, all masked with the
// key in blocks/xor.dat; and in blocks/index, the block index and what each
// file holds.

#ifndef FLOWCOIN_NODE_BLOCKSTORAGE_H
#define FLOWCOIN_NODE_BLOCKSTORAGE_H

#include <chain.h>
#include <consensus/params.h>
#include <crypto/common.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <kernel/cs_main.h>
#include <primitives/block.h>
#include <serialize.h>
#include <threadsafety.h>
#include <uint256.h>
#include <undo.h>
#include <util/obfuscation.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace flow::node {

/** The largest block file: eight full blocks. Bitcoin Core's 128 MiB, made
 *  for blocks of 4 MB, would hold one. */
inline constexpr uint32_t MAX_BLOCKFILE_SIZE{1u << 30};
/** The block and undo files grow in chunks of these, as Bitcoin Core's do. */
inline constexpr size_t BLOCKFILE_CHUNK_SIZE{16u << 20};
inline constexpr size_t UNDOFILE_CHUNK_SIZE{1u << 20};
/** Before each record: the chain's message start and the length of the data. */
inline constexpr uint32_t STORAGE_HEADER_BYTES{4 + 4};
/** An undo record has its checksum after the data. */
inline constexpr uint32_t UNDO_DATA_DISK_OVERHEAD{STORAGE_HEADER_BYTES + uint256::SIZE};

/** A block or undo record that cannot be written or read back as written:
 *  a file that cannot be opened, a failed write, a full disk, or a record
 *  that does not check out. Bitcoin Core logs these and returns false. */
class BlockFileError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** What a block file and its undo file hold, after Bitcoin Core's
 *  CBlockFileInfo. */
struct BlockFileInfo {
    uint32_t blocks{0};
    /** The bytes used in the block file and in the undo file. */
    uint32_t size{0};
    uint32_t undo_size{0};
    uint32_t height_first{0};
    uint32_t height_last{0};
    uint64_t time_first{0};
    uint64_t time_last{0};

    void AddBlock(uint32_t height, uint64_t time) noexcept;

    friend bool operator==(const BlockFileInfo&, const BlockFileInfo&) = default;

    /** Every field a varint, in this order, as in Bitcoin Core. */
    SERIALIZE_METHODS(BlockFileInfo, obj)
    {
        READWRITE(VARINT(obj.blocks), VARINT(obj.size), VARINT(obj.undo_size), VARINT(obj.height_first),
                  VARINT(obj.height_last), VARINT(obj.time_first), VARINT(obj.time_last));
    }
};

/** The block index database's records, by their first key byte, as in
 *  Bitcoin Core: under 'b' and a block's hash, the block as DiskBlockIndex
 *  serializes it; under 'f' and a file's number as 4 bytes, what the file
 *  holds, as BlockFileInfo serializes it; under 'l', the number of the last
 *  block file as 4 bytes; under 'R', while a reindex is under way, '1'; and
 *  under 'F' and a flag's name, '1' or '0'. */
inline constexpr uint8_t DB_BLOCK_INDEX{'b'};
inline constexpr uint8_t DB_BLOCK_FILES{'f'};
inline constexpr uint8_t DB_LAST_BLOCK{'l'};
inline constexpr uint8_t DB_REINDEX_FLAG{'R'};
inline constexpr uint8_t DB_FLAG{'F'};

/**
 * The block index database, blocks/index, after Bitcoin Core's BlockTreeDB:
 * every block the node keeps, with where it and its undo data are, and what
 * each block file holds. Its values are not masked, as in Bitcoin Core: they
 * are headers, counts and positions, nothing a transaction chose. Every
 * method throws DBError when the database fails or a record does not parse.
 */
class BlockTreeDB
{
public:
    /** Open or create the database at path, unmasked whatever db_options say. */
    BlockTreeDB(const std::string& path, const DBWrapper::Options& db_options);

    /** Write what the files hold, the last block file and the blocks in one
     *  batch, synced to disk. Each block must be kept, phash_block set. */
    void WriteBatchSync(std::span<const std::pair<int, const BlockFileInfo*>> file_info, int last_file,
                        std::span<const BlockIndex* const> blocks);
    /** What block file `file` holds; none if the database has no record of it. */
    std::optional<BlockFileInfo> ReadBlockFileInfo(int file) const;
    /** The last block file; none for a new database. */
    std::optional<int> ReadLastBlockFile() const;

    /** Mark a reindex as under way, or as done. */
    void WriteReindexing(bool reindexing);
    bool IsReindexing() const;

    /** A named flag, such as whether block files were pruned. */
    void WriteFlag(std::string_view name, bool value);
    std::optional<bool> ReadFlag(std::string_view name) const;

    /**
     * Read every block, after Bitcoin Core's LoadBlockIndexGuts.
     * insert_block_index(hash) gives the BlockIndex kept under a hash,
     * made if need be, or null for the null hash; each record fills in its
     * block's and links the parent's as pprev. A record that lies under
     * another hash than its header's, has a status flag or validity level
     * Bitcoin Core does not have, or fails its proof of work is a DBError,
     * as one that does not parse; Bitcoin Core checks only the proof of
     * work.
     */
    void LoadBlockIndexGuts(const consensus::Params& params,
                            const std::function<BlockIndex*(const uint256&)>& insert_block_index) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    DBWrapper m_db;
};

/** A block hash's hash for the block index, after Bitcoin Core's
 *  BlockHasher: eight of its bytes, which proof of work leaves random.
 *  Bitcoin Core takes the first eight, the low ones in its byte order;
 *  FlowCoin's hashes compare as big-endian numbers (uint256.h), so proof of
 *  work zeros the first bytes, and the last eight are taken. */
struct BlockHasher {
    size_t operator()(const uint256& hash) const noexcept
    {
        return static_cast<size_t>(crypto::ReadLE64(hash.data() + uint256::SIZE - 8));
    }
};

/** Every block the node knows, under its hash. */
using BlockMap = std::unordered_map<uint256, BlockIndex, BlockHasher>;

/**
 * Orders blocks from the worst tip to the best, after Bitcoin Core's
 * CBlockIndexWorkComparator: by chain work, then by sequence id, the lower
 * the better, then by address, the lower the better, for blocks loaded from
 * disk, which share their sequence ids. Two blocks compare equal only if
 * they are one. Transparent, so that a set of blocks can be searched for a
 * pointer to a const block.
 */
struct BlockIndexWorkComparator {
    using is_transparent = void;
    bool operator()(const BlockIndex* a, const BlockIndex* b) const;
};

/**
 * The block files and the block index, after Bitcoin Core's BlockManager. A
 * block is appended to the last block file, or to a new one when it would
 * not fit, and its undo data to the undo file of the same number once the
 * block is connected. Each record is the chain's message start, the length
 * of the data as 4 bytes, and the data; an undo record ends with
 * cSHAKE256(S = "FLC/undo") of the parent block's hash and the data. The
 * block index lives in memory, every block under its hash, and the blocks
 * and files changed since its last write go to the block index database,
 * blocks/index, with the next. Every read runs on any thread: ReadRawBlock
 * and ReadBlockUndo read into buffers of their own, and ReadBlock takes the
 * manager's spare buffer from a slot under its own small mutex, reads and
 * parses without the lock, and puts the buffer back if it is the larger, so
 * a reader never holds the lock for the whole read and a second reader
 * simply allocates its own buffer, as Bitcoin Core's does.
 */
class BlockManager
{
public:
    struct Options {
        std::filesystem::path blocks_dir;
        /** Mask the files of a new blocks directory, as Bitcoin Core does
         *  unless -blocksxor=0. */
        bool use_xor{true};
        /** Smaller files for tests, as Bitcoin Core's -fastprune makes. A
         *  block that does not fit gets a file of its own. */
        uint32_t max_blockfile_size{MAX_BLOCKFILE_SIZE};
        /** The block index database's, blocks_dir/index. */
        DBWrapper::Options block_tree_db{};
    };

    /** Set up the blocks directory, creating it and the key file xor.dat
     *  when they are missing, and open the block index database. Throws
     *  BlockFileError for a key file that is not 8 bytes, a directory that
     *  holds files but no key file, and a key that masks anything when
     *  use_xor is off; DBError when the database cannot be opened. params
     *  must outlive the manager. */
    BlockManager(const ChainParams& params, Options options);

    /**
     * Load the block index and what the block files hold from the block
     * index database, after Bitcoin Core's LoadBlockIndexDB, before anything
     * is added or written: std::logic_error after. Each block's chain work,
     * latest time, chain transaction count and skip pointer are worked out;
     * a block whose parent failed is marked BLOCK_FAILED_VALID, as is one
     * marked BLOCK_FAILED_CHILD, which loses that flag, to be written with
     * the next write. Throws DBError for a block whose header, rebuilt from
     * the index, does not hash to its key (a parent with no record of its
     * own), a block without a parent that is not this chain's genesis block,
     * a height that does not follow the parent's, or a block in a file past
     * the last; BlockFileError for a block file that holds blocks and is
     * missing.
     */
    void LoadBlockIndexDB() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Write the blocks and files changed since the last write, and the last
     *  block file, to the block index database in one batch, synced. */
    void WriteBlockIndexDB() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** The block under hash; null if there is none. */
    BlockIndex* LookupBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    const BlockIndex* LookupBlockIndex(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Every block, in no order. */
    std::vector<BlockIndex*> GetAllBlockIndices() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    std::vector<const BlockIndex*> GetAllBlockIndices() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /**
     * Add header to the block index, after Bitcoin Core's AddToBlockIndex,
     * under its parent, which must be there unless header is this chain's
     * genesis block (std::logic_error otherwise), and raised to
     * BLOCK_VALID_TREE; the block already there if it is. best_header
     * becomes the block if it is null or the block has more work.
     */
    BlockIndex* AddToBlockIndex(const BlockHeader& header, BlockIndex*& best_header) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Write block with the next WriteBlockIndexDB. */
    void SetDirty(BlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { m_dirty_blockindex.insert(&block); }
    /** Blocks whose transactions are counted while an ancestor's are not,
     *  under their parent, after Bitcoin Core's m_blocks_unlinked. */
    std::multimap<BlockIndex*, BlockIndex*>& BlocksUnlinked() noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        return m_blocks_unlinked;
    }
    const std::multimap<BlockIndex*, BlockIndex*>& BlocksUnlinked() const noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        return m_blocks_unlinked;
    }

    const Obfuscation& GetObfuscation() const noexcept { return m_obfuscation; }

    /** Append block, at height, to the block files: the position of its
     *  data, after the record's header. */
    FlatFilePos WriteBlock(const Block& block, int height) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The serialized block whose data is at pos. */
    std::vector<uint8_t> ReadRawBlock(const FlatFilePos& pos) const;
    /** The block whose data is at pos, checked for its proof of work and,
     *  when given, its hash. */
    Block ReadBlock(const FlatFilePos& pos, const std::optional<uint256>& expected_hash = std::nullopt) const;

    /** Append the undo data of the block at height, kept in block file
     *  block_file and whose parent is prev_hash, to the undo file of that
     *  number: the position of its data. */
    FlatFilePos WriteBlockUndo(const BlockUndo& undo, const uint256& prev_hash, int block_file,
                               int height) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The undo data at pos of the block whose parent is prev_hash, checked
     *  against its checksum. */
    BlockUndo ReadBlockUndo(const FlatFilePos& pos, const uint256& prev_hash) const;

    /** The block of index, checked against its hash. */
    Block ReadBlock(const BlockIndex& index) const;
    /** Write the undo data of the block of index unless it has some, after
     *  Bitcoin Core's WriteBlockUndo: index gets its position and is written
     *  with the next WriteBlockIndexDB. The block must be on disk and not be
     *  the genesis block (std::logic_error otherwise). */
    void WriteBlockUndo(const BlockUndo& undo, BlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The undo data of the block of index; BlockFileError if it has none. */
    BlockUndo ReadBlockUndo(const BlockIndex& index) const;

    /** Commit block file file and, unless finalize comes without
     *  finalize_undo, its undo file to stable storage; finalizing cuts each
     *  back to its data first. False if any of it failed; true with nothing
     *  to flush before the first block. */
    bool FlushBlockFile(int file, bool finalize, bool finalize_undo) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Commit the block file blocks are appended to, and its undo file, to
     *  stable storage, after Bitcoin Core's FlushChainstateBlockFile. */
    bool FlushChainstateBlockFile() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    const std::filesystem::path& BlocksDir() const noexcept { return m_opts.blocks_dir; }

    /** What block file file holds; null for a file not yet started. */
    const BlockFileInfo* GetBlockFileInfo(int file) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The highest block file number started, -1 for none. */
    int MaxBlockfileNum() const noexcept EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        AssertLockHeld(cs_main);
        return static_cast<int>(m_blockfile_info.size()) - 1;
    }

private:
    /** The block under hash, made if need be; null for the null hash. */
    BlockIndex* InsertBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** The block index half of LoadBlockIndexDB. */
    void LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Where add_size bytes of the block at height go: the next file if
     *  they do not fit in the last one, which is then finalized. */
    FlatFilePos FindNextBlockPos(uint32_t add_size, int height, uint64_t time) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    FlatFilePos FindUndoPos(int file, uint32_t add_size) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool FlushUndoFile(int file, bool finalize) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    BlockFileInfo& FileInfo(int file) { return m_blockfile_info[static_cast<size_t>(file)]; }
    const BlockFileInfo& FileInfo(int file) const { return m_blockfile_info[static_cast<size_t>(file)]; }

    const ChainParams& m_params;
    const Options m_opts;
    const Obfuscation m_obfuscation;
    const FlatFileSeq m_block_files;
    const FlatFileSeq m_undo_files;
    BlockTreeDB m_block_tree_db GUARDED_BY(cs_main);
    std::vector<BlockFileInfo> m_blockfile_info;
    BlockMap m_block_index GUARDED_BY(cs_main);
    /** What changed since the last WriteBlockIndexDB. */
    std::set<BlockIndex*> m_dirty_blockindex;
    std::set<int> m_dirty_fileinfo;
    std::multimap<BlockIndex*, BlockIndex*> m_blocks_unlinked;
    /** The block file blocks are appended to, and the highest height whose
     *  undo data is in its undo file, so that the undo file is finalized
     *  with the block file when it has caught up. */
    struct Cursor {
        int file_num{0};
        int undo_height{0};
    };
    Cursor m_cursor GUARDED_BY(cs_main);
    /** The spare buffer ReadBlock reads a block into, in a slot guarded by
     *  m_read_buffer_mutex, so that a large block is not allocated and zeroed
     *  by the kernel every time: it grows to the largest block read and keeps
     *  its capacity. ReadBlock takes it from the slot under the lock, reads
     *  and parses without the lock, and puts it back if it is the larger, so
     *  any thread may read a block without holding the lock for the read. */
    mutable std::mutex m_read_buffer_mutex;
    mutable std::vector<uint8_t> m_read_buffer;
};

} // namespace flow::node

#endif // FLOWCOIN_NODE_BLOCKSTORAGE_H
