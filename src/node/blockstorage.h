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
#include <dbwrapper.h>
#include <flatfile.h>
#include <kernel/chainparams.h>
#include <primitives/block.h>
#include <serialize.h>
#include <uint256.h>
#include <undo.h>
#include <util/obfuscation.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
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
                            const std::function<BlockIndex*(const uint256&)>& insert_block_index) const;

private:
    DBWrapper m_db;
};

/**
 * The block and undo files, after the file half of Bitcoin Core's
 * BlockManager. A block is appended to the last block file, or to a new one
 * when it would not fit, and its undo data to the undo file of the same
 * number once the block is connected. Each record is the chain's message
 * start, the length of the data as 4 bytes, and the data; an undo record
 * ends with cSHAKE256(S = "FLC/undo") of the parent block's hash and the
 * data. Reads only read files and may run on any thread; writes and flushes
 * must be serialized by the caller, as cs_main serializes them in Bitcoin
 * Core.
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
    };

    /** Set up the blocks directory, creating it and the key file xor.dat
     *  when they are missing. Throws BlockFileError for a key file that is
     *  not 8 bytes, a directory that holds files but no key file, and a key
     *  that masks anything when use_xor is off. params must outlive the
     *  manager. */
    BlockManager(const ChainParams& params, Options options);

    const Obfuscation& GetObfuscation() const noexcept { return m_obfuscation; }

    /** Append block, at height, to the block files: the position of its
     *  data, after the record's header. */
    FlatFilePos WriteBlock(const Block& block, int height);
    /** The serialized block whose data is at pos. */
    std::vector<uint8_t> ReadRawBlock(const FlatFilePos& pos) const;
    /** The block whose data is at pos, checked for its proof of work and,
     *  when given, its hash. */
    Block ReadBlock(const FlatFilePos& pos, const std::optional<uint256>& expected_hash = std::nullopt) const;

    /** Append the undo data of the block at height, kept in block file
     *  block_file and whose parent is prev_hash, to the undo file of that
     *  number: the position of its data. */
    FlatFilePos WriteBlockUndo(const BlockUndo& undo, const uint256& prev_hash, int block_file, int height);
    /** The undo data at pos of the block whose parent is prev_hash, checked
     *  against its checksum. */
    BlockUndo ReadBlockUndo(const FlatFilePos& pos, const uint256& prev_hash) const;

    /** Commit block file file and, unless finalize comes without
     *  finalize_undo, its undo file to stable storage; finalizing cuts each
     *  back to its data first. False if any of it failed; true with nothing
     *  to flush before the first block. */
    bool FlushBlockFile(int file, bool finalize, bool finalize_undo);

    /** What block file file holds; null for a file not yet started. */
    const BlockFileInfo* GetBlockFileInfo(int file) const;
    /** The highest block file number started, -1 for none. */
    int MaxBlockfileNum() const noexcept { return static_cast<int>(m_blockfile_info.size()) - 1; }

private:
    /** Where add_size bytes of the block at height go: the next file if
     *  they do not fit in the last one, which is then finalized. */
    FlatFilePos FindNextBlockPos(uint32_t add_size, int height, uint64_t time);
    FlatFilePos FindUndoPos(int file, uint32_t add_size);
    bool FlushUndoFile(int file, bool finalize);
    BlockFileInfo& FileInfo(int file) { return m_blockfile_info[static_cast<size_t>(file)]; }
    const BlockFileInfo& FileInfo(int file) const { return m_blockfile_info[static_cast<size_t>(file)]; }

    const ChainParams& m_params;
    const Options m_opts;
    const Obfuscation m_obfuscation;
    const FlatFileSeq m_block_files;
    const FlatFileSeq m_undo_files;
    std::vector<BlockFileInfo> m_blockfile_info;
    /** The block file blocks are appended to, and the highest height whose
     *  undo data is in its undo file, so that the undo file is finalized
     *  with the block file when it has caught up. */
    struct Cursor {
        int file_num{0};
        int undo_height{0};
    };
    Cursor m_cursor;
};

} // namespace flow::node

#endif // FLOWCOIN_NODE_BLOCKSTORAGE_H
