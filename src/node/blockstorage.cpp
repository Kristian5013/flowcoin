// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <node/blockstorage.h>

#include <arith_uint256.h>
#include <consensus/consensus.h>
#include <crypto/sha3.h>
#include <hash.h>
#include <kernel/cs_main.h>
#include <pow.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <util/fs_helpers.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <ios>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace flow::node {
namespace {

std::string_view AsChars(std::span<const uint8_t> bytes) noexcept
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::span<const uint8_t> AsBytes(std::string_view chars) noexcept
{
    return {reinterpret_cast<const uint8_t*>(chars.data()), chars.size()};
}

/** The block index database is not masked, whatever the caller's options say. */
DBWrapper::Options Unmasked(DBWrapper::Options options) noexcept
{
    options.obfuscate = false;
    return options;
}

/** The key of a block index database record: its prefix byte and fields. */
template <typename... T>
std::vector<uint8_t> DBKey(uint8_t prefix, const T&... fields)
{
    std::vector<uint8_t> key;
    VectorWriter writer{key};
    writer << prefix;
    ((writer << fields), ...);
    return key;
}

template <typename T>
std::vector<uint8_t> DBValue(const T& value)
{
    std::vector<uint8_t> bytes;
    VectorWriter{bytes} << value;
    return bytes;
}

/** Read a T that takes up all of bytes; DBError if it does not parse. */
template <typename T>
T ParseDBValue(std::string_view bytes, const std::string& what)
{
    try {
        SpanReader reader{AsBytes(bytes)};
        T value{};
        reader >> value;
        if (!reader.empty()) throw DeserializeError{"bytes left over"};
        return value;
    } catch (const DeserializeError& e) {
        throw DBError{"block index database: " + what + " does not parse: " + e.what()};
    }
}

/** A flag's value, '1' or '0'. */
bool ParseDBFlag(std::string_view bytes, const std::string& what)
{
    if (bytes == "1") return true;
    if (bytes == "0") return false;
    throw DBError{"block index database: " + what + " is neither '1' nor '0'"};
}

/** Whether status holds only flags Bitcoin Core has, and a validity level
 *  it has. */
bool KnownStatus(uint32_t status) noexcept
{
    if ((status & ~uint32_t{BLOCK_VALID_MASK | BLOCK_HAVE_MASK | BLOCK_FAILED_VALID | BLOCK_FAILED_CHILD}) != 0) {
        return false;
    }
    return (status & BLOCK_VALID_MASK) <= BLOCK_VALID_SCRIPTS;
}

std::string Describe(const FlatFilePos& pos)
{
    return "file " + std::to_string(pos.file) + " at " + std::to_string(pos.pos);
}

/** cSHAKE256(S = "FLC/undo") of the parent block's hash and the undo data,
 *  as Bitcoin Core hashes them with double SHA-256: undo data read back for
 *  another block than it was written for does not check out. */
uint256 UndoChecksum(const uint256& prev_hash, std::span<const uint8_t> data)
{
    static const crypto::CSHAKE256 hasher{"FLC/undo"};
    HashWriter writer{hasher};
    writer << prev_hash;
    writer.write(data);
    return writer.GetHash();
}

/** The key of the block files, from blocks_dir/xor.dat, after Bitcoin
 *  Core's InitBlocksdirXorKey: a new directory gets a random key, or the key
 *  of zeros without use_xor, written to the file once and for all. */
Obfuscation InitXorKey(const std::filesystem::path& blocks_dir, bool use_xor)
{
    const std::filesystem::path key_path = blocks_dir / "xor.dat";
    std::array<uint8_t, Obfuscation::KEY_SIZE> key{};
    try {
        std::filesystem::create_directories(blocks_dir);
        if (std::filesystem::exists(key_path)) {
            std::FILE* file = std::fopen(key_path.c_str(), "rb");
            if (!file) throw BlockFileError{"cannot open " + key_path.string()};
            std::array<uint8_t, Obfuscation::KEY_SIZE + 1> bytes{};
            const size_t got = std::fread(bytes.data(), 1, bytes.size(), file);
            std::fclose(file);
            if (got != Obfuscation::KEY_SIZE) throw BlockFileError{key_path.string() + " is not 8 bytes"};
            std::copy_n(bytes.begin(), key.size(), key.begin());
        } else {
            // A first start leaves nothing in the directory but hidden files,
            // such as a lock. Bitcoin Core takes a directory with more for one
            // from before its key, and leaves it unmasked; FlowCoin has no such
            // directories, and block files without their key cannot be read.
            for (const auto& entry : std::filesystem::directory_iterator{blocks_dir}) {
                if (!entry.is_regular_file() || !entry.path().filename().string().starts_with('.')) {
                    throw BlockFileError{blocks_dir.string() + " holds files but no xor.dat"};
                }
            }
            if (use_xor) GetRandBytes(key);
            // Committed with its directory entry, as the block files it masks
            // are once they are flushed.
            std::FILE* file = std::fopen(key_path.c_str(), "wbx");
            if (!file) throw BlockFileError{"cannot create " + key_path.string()};
            const bool written = std::fwrite(key.data(), 1, key.size(), file) == key.size() && FileCommit(file);
            if (std::fclose(file) != 0 || !written) throw BlockFileError{"cannot write " + key_path.string()};
            DirectoryCommit(blocks_dir);
        }
    } catch (const std::filesystem::filesystem_error& e) {
        throw BlockFileError{e.what()};
    }
    const Obfuscation obfuscation{key};
    if (!use_xor && obfuscation) {
        throw BlockFileError{"the block files are masked with the key in " + key_path.string() +
                             ", which cannot be turned off"};
    }
    return obfuscation;
}

/** Write the record whose data starts STORAGE_HEADER_BYTES after pos: the
 *  message start, the length of data, data and trailer. */
void WriteRecord(const FlatFileSeq& files, const MessageStartChars& message_start, const FlatFilePos& pos,
                 std::span<const uint8_t> data, std::span<const uint8_t> trailer)
{
    AutoFile file = files.Open(pos);
    if (file.IsNull()) throw BlockFileError{"cannot open " + files.FileName(pos).string()};
    try {
        file << message_start << static_cast<uint32_t>(data.size());
        file.write(data);
        file.write(trailer);
    } catch (const std::ios_base::failure& e) {
        throw BlockFileError{"cannot write to " + files.FileName(pos).string() + ": " + e.what()};
    }
    if (file.fclose() != 0) throw BlockFileError{"cannot close " + files.FileName(pos).string()};
}

/** The data of the record whose data is at data_pos, and the trailer bytes
 *  after it. The length is checked against max_size and against the file
 *  before anything is allocated for it, so that a rotted length fails. */
void ReadRecord(const FlatFileSeq& files, const MessageStartChars& message_start,
                const FlatFilePos& data_pos, size_t trailer, uint64_t max_size, std::vector<uint8_t>& buffer)
{
    if (data_pos.IsNull() || data_pos.pos < STORAGE_HEADER_BYTES) {
        throw BlockFileError{"no record has its data at " + Describe(data_pos)};
    }
    const FlatFilePos record{data_pos.file, data_pos.pos - STORAGE_HEADER_BYTES};
    const std::filesystem::path path = files.FileName(record);
    AutoFile file = files.Open(record, /*read_only=*/true);
    if (file.IsNull()) throw BlockFileError{"cannot open " + path.string()};
    try {
        MessageStartChars start;
        uint32_t size;
        file >> start >> size;
        if (start != message_start) {
            throw BlockFileError{"the record at " + Describe(record) + " starts with another chain's message start"};
        }
        std::error_code ec;
        const uint64_t file_size = std::filesystem::file_size(path, ec);
        if (ec || size > max_size || uint64_t{data_pos.pos} + size + trailer > file_size) {
            throw BlockFileError{"the record at " + Describe(record) + " runs past its file"};
        }
        // Resizing the caller's buffer reuses its allocation whenever it is
        // large enough, so a big block is not handed out and zeroed by the
        // kernel on every read: the buffer grows to the largest record read
        // and its capacity stays there.
        buffer.resize(size + trailer);
        file.read(buffer);
    } catch (const std::ios_base::failure& e) {
        throw BlockFileError{"cannot read the record at " + Describe(record) + ": " + e.what()};
    }
}

/** A T that takes up all of bytes. */
template <typename T>
T Parse(std::span<const uint8_t> bytes, const FlatFilePos& pos, const char* what)
{
    try {
        SpanReader reader{bytes};
        T value{};
        reader >> value;
        if (!reader.empty()) throw DeserializeError{"bytes left over"};
        return value;
    } catch (const DeserializeError& e) {
        throw BlockFileError{std::string{what} + " at " + Describe(pos) + " does not parse: " + e.what()};
    }
}

} // namespace

void BlockFileInfo::AddBlock(uint32_t height, uint64_t time) noexcept
{
    if (blocks == 0 || height_first > height) height_first = height;
    if (blocks == 0 || time_first > time) time_first = time;
    ++blocks;
    if (height > height_last) height_last = height;
    if (time > time_last) time_last = time;
}

bool BlockIndexWorkComparator::operator()(const BlockIndex* a, const BlockIndex* b) const
{
    // The most work first...
    if (a->chain_work > b->chain_work) return false;
    if (a->chain_work < b->chain_work) return true;
    // ...then the one that could be connected first...
    if (a->sequence_id < b->sequence_id) return false;
    if (a->sequence_id > b->sequence_id) return true;
    // ...and, for blocks loaded from disk, the lower address, as in Bitcoin
    // Core: std::less, since raw pointers to different blocks do not compare.
    return std::less<const BlockIndex*>{}(b, a);
}

BlockManager::BlockManager(const ChainParams& params, Options options)
    : m_params{params}, m_opts{std::move(options)}, m_obfuscation{InitXorKey(m_opts.blocks_dir, m_opts.use_xor)},
      m_block_files{m_opts.blocks_dir, "blk", BLOCKFILE_CHUNK_SIZE, m_obfuscation},
      m_undo_files{m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE, m_obfuscation},
      m_block_tree_db{(m_opts.blocks_dir / "index").string(), m_opts.block_tree_db}
{
}

BlockIndex* BlockManager::LookupBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    const auto it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const BlockIndex* BlockManager::LookupBlockIndex(const uint256& hash) const
{
    AssertLockHeld(cs_main);
    const auto it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

std::vector<BlockIndex*> BlockManager::GetAllBlockIndices()
{
    AssertLockHeld(cs_main);
    std::vector<BlockIndex*> blocks;
    blocks.reserve(m_block_index.size());
    for (auto& [hash, block] : m_block_index) blocks.push_back(&block);
    return blocks;
}

std::vector<const BlockIndex*> BlockManager::GetAllBlockIndices() const
{
    AssertLockHeld(cs_main);
    std::vector<const BlockIndex*> blocks;
    blocks.reserve(m_block_index.size());
    for (const auto& [hash, block] : m_block_index) blocks.push_back(&block);
    return blocks;
}

BlockIndex* BlockManager::InsertBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    if (hash.IsNull()) return nullptr;
    const auto [it, inserted] = m_block_index.try_emplace(hash);
    if (inserted) it->second.phash_block = &it->first;
    return &it->second;
}

BlockIndex* BlockManager::AddToBlockIndex(const BlockHeader& header, BlockIndex*& best_header)
{
    AssertLockHeld(cs_main);
    const uint256 hash = header.GetHash();
    if (BlockIndex* known = LookupBlockIndex(hash)) return known;
    BlockIndex* parent = nullptr;
    if (header.prev_hash.IsNull()) {
        if (hash != m_params.GetConsensus().hash_genesis_block) {
            throw std::logic_error{"AddToBlockIndex: a block without a parent must be the genesis block"};
        }
    } else {
        parent = LookupBlockIndex(header.prev_hash);
        if (parent == nullptr) throw std::logic_error{"AddToBlockIndex: the parent is not in the block index"};
    }

    const auto [it, inserted] = m_block_index.try_emplace(hash, header);
    BlockIndex& block = it->second;
    block.phash_block = &it->first;
    if (parent != nullptr) {
        block.pprev = parent;
        block.height = parent->height + 1;
        block.BuildSkip();
    }
    block.time_max = parent != nullptr ? std::max(parent->time_max, block.time) : block.time;
    block.chain_work = (parent != nullptr ? parent->chain_work : arith_uint256{}) + GetBlockProof(block);
    block.RaiseValidity(BLOCK_VALID_TREE);
    if (best_header == nullptr || best_header->chain_work < block.chain_work) best_header = &block;
    m_dirty_blockindex.insert(&block);
    return &block;
}

void BlockManager::LoadBlockIndex()
{
    AssertLockHeld(cs_main);
    m_block_tree_db.LoadBlockIndexGuts(m_params.GetConsensus(),
                                       [this](const uint256& hash) { return InsertBlockIndex(hash); });

    // In height order, so that each parent is done before its children.
    std::vector<BlockIndex*> sorted = GetAllBlockIndices();
    std::ranges::sort(sorted, {}, &BlockIndex::height);
    for (BlockIndex* block : sorted) {
        const std::string what = "block index database: the block " + block->GetBlockHash().ToHex();
        // A parent with no record of its own was made empty by its child's.
        if (block->GetBlockHeader().GetHash() != block->GetBlockHash()) throw DBError{what + " has no record"};
        if (block->pprev == nullptr) {
            if (block->GetBlockHash() != m_params.GetConsensus().hash_genesis_block) {
                throw DBError{what + " has no parent and is not this chain's genesis block"};
            }
        } else if (block->height != block->pprev->height + 1) {
            throw DBError{what + " is not at the height after its parent's"};
        }

        block->chain_work = (block->pprev != nullptr ? block->pprev->chain_work : arith_uint256{}) +
                            GetBlockProof(*block);
        block->time_max = block->pprev != nullptr ? std::max(block->pprev->time_max, block->time) : block->time;
        // The chain's transactions are counted up to a block once its own
        // and every ancestor's are; a block whose own are counted but an
        // ancestor's not waits under its parent.
        if (block->tx_count > 0) {
            if (block->pprev == nullptr) {
                block->chain_tx_count = block->tx_count;
            } else if (block->pprev->chain_tx_count > 0) {
                block->chain_tx_count = block->pprev->chain_tx_count + block->tx_count;
            } else {
                block->chain_tx_count = 0;
                m_blocks_unlinked.emplace(block->pprev, block);
            }
        }
        // As in Bitcoin Core, BLOCK_FAILED_CHILD becomes BLOCK_FAILED_VALID,
        // and a failed block's descendants are failed too, either change
        // written back with the next write.
        if ((block->status & BLOCK_FAILED_CHILD) != 0) {
            block->status = (block->status & ~uint32_t{BLOCK_FAILED_CHILD}) | BLOCK_FAILED_VALID;
            m_dirty_blockindex.insert(block);
        }
        if ((block->status & BLOCK_FAILED_VALID) == 0 && block->pprev != nullptr &&
            (block->pprev->status & BLOCK_FAILED_VALID) != 0) {
            block->status |= BLOCK_FAILED_VALID;
            m_dirty_blockindex.insert(block);
        }
        block->BuildSkip();
    }
}

void BlockManager::LoadBlockIndexDB()
{
    AssertLockHeld(cs_main);
    if (!m_block_index.empty() || !m_blockfile_info.empty()) {
        throw std::logic_error{"LoadBlockIndexDB: the block index is loaded before anything is added or written"};
    }
    LoadBlockIndex();

    // The files up to the last, each with what it holds or, as in Bitcoin
    // Core, nothing.
    if (const std::optional<int> last = m_block_tree_db.ReadLastBlockFile()) {
        for (int file = 0; file <= *last; ++file) {
            m_blockfile_info.push_back(m_block_tree_db.ReadBlockFileInfo(file).value_or(BlockFileInfo{}));
        }
        m_cursor = Cursor{*last, 0};
    }

    std::set<int> files;
    for (const auto& [hash, block] : m_block_index) {
        if ((block.status & BLOCK_HAVE_DATA) == 0) continue;
        if (block.file > MaxBlockfileNum()) {
            throw DBError{"block index database: the block " + hash.ToHex() + " is in a file past the last"};
        }
        files.insert(block.file);
    }
    for (const int file : files) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(m_block_files.FileName(FlatFilePos{file, 0}), ec)) {
            throw BlockFileError{"block file " + std::to_string(file) + " holds blocks and is missing"};
        }
    }
}

void BlockManager::WriteBlockIndexDB()
{
    AssertLockHeld(cs_main);
    std::vector<std::pair<int, const BlockFileInfo*>> files;
    files.reserve(m_dirty_fileinfo.size());
    for (const int file : m_dirty_fileinfo) files.emplace_back(file, &FileInfo(file));
    const std::vector<const BlockIndex*> blocks(m_dirty_blockindex.begin(), m_dirty_blockindex.end());
    // Before the first block, file 0, as in Bitcoin Core.
    m_block_tree_db.WriteBatchSync(files, std::max(MaxBlockfileNum(), 0), blocks);
    m_dirty_fileinfo.clear();
    m_dirty_blockindex.clear();
}

const BlockFileInfo* BlockManager::GetBlockFileInfo(int file) const
{
    AssertLockHeld(cs_main);
    if (file < 0 || file > MaxBlockfileNum()) return nullptr;
    return &FileInfo(file);
}

FlatFilePos BlockManager::FindNextBlockPos(uint32_t add_size, int height, uint64_t time)
{
    AssertLockHeld(cs_main);
    const int last_file = m_cursor.file_num;
    int file = last_file;
    if (MaxBlockfileNum() < file) m_blockfile_info.resize(static_cast<size_t>(file) + 1);
    // A block larger than a file gets a file of its own.
    const uint64_t max_size = std::max<uint64_t>(m_opts.max_blockfile_size, uint64_t{add_size} + 1);
    bool finalize_undo = false;
    while (FileInfo(file).size + uint64_t{add_size} >= max_size) {
        // The undo file is finalized with its block file when it has caught
        // up with it; when it lags, the undo data of the file's last block
        // finalizes it (WriteBlockUndo).
        finalize_undo = FileInfo(file).height_last == static_cast<uint32_t>(m_cursor.undo_height);
        file = MaxBlockfileNum() + 1;
        m_cursor = Cursor{file, 0};
        m_blockfile_info.resize(static_cast<size_t>(file) + 1);
    }
    BlockFileInfo& info = FileInfo(file);
    const FlatFilePos pos{file, info.size};
    if (file != last_file) {
        // The flush concerns blocks already written, so this block does not
        // fail with it, as in Bitcoin Core.
        FlushBlockFile(last_file, /*finalize=*/true, finalize_undo);
    }
    bool out_of_space{false};
    m_block_files.Allocate(pos, add_size, out_of_space);
    if (out_of_space) throw BlockFileError{"the disk is too full for block file " + std::to_string(file)};
    info.AddBlock(static_cast<uint32_t>(height), time);
    info.size += add_size;
    m_dirty_fileinfo.insert(file);
    return pos;
}

FlatFilePos BlockManager::FindUndoPos(int file, uint32_t add_size)
{
    AssertLockHeld(cs_main);
    BlockFileInfo& info = FileInfo(file);
    if (uint64_t{info.undo_size} + add_size > std::numeric_limits<uint32_t>::max()) {
        throw BlockFileError{"undo file " + std::to_string(file) + " is full"};
    }
    const FlatFilePos pos{file, info.undo_size};
    bool out_of_space{false};
    m_undo_files.Allocate(pos, add_size, out_of_space);
    if (out_of_space) throw BlockFileError{"the disk is too full for undo file " + std::to_string(file)};
    info.undo_size += add_size;
    m_dirty_fileinfo.insert(file);
    return pos;
}

FlatFilePos BlockManager::WriteBlock(const Block& block, int height)
{
    AssertLockHeld(cs_main);
    std::vector<uint8_t> data;
    VectorWriter{data} << block;
    if (data.size() > MAX_BLOCK_SIZE) throw std::logic_error{"WriteBlock: the block is larger than a block may be"};
    const uint32_t size = static_cast<uint32_t>(data.size());
    FlatFilePos pos = FindNextBlockPos(size + STORAGE_HEADER_BYTES, height, block.header.time);
    WriteRecord(m_block_files, m_params.MessageStart(), pos, data, {});
    pos.pos += STORAGE_HEADER_BYTES;
    return pos;
}

std::vector<uint8_t> BlockManager::ReadRawBlock(const FlatFilePos& pos) const
{
    std::vector<uint8_t> data;
    ReadRecord(m_block_files, m_params.MessageStart(), pos, 0, MAX_BLOCK_SIZE, data);
    return data;
}

Block BlockManager::ReadBlock(const FlatFilePos& pos, const std::optional<uint256>& expected_hash) const
{
    // Take the spare buffer from its slot under the lock, then read and parse
    // without it: a reader never holds the lock for the whole read, and a
    // second reader that finds the slot empty allocates its own buffer, as
    // Bitcoin Core's does. The buffer goes back to the slot once it is
    // parsed, so the next read reuses it; a read that throws leaves the slot
    // empty and the next read allocates one.
    std::vector<uint8_t> buffer;
    {
        std::lock_guard<std::mutex> lock(m_read_buffer_mutex);
        buffer = std::exchange(m_read_buffer, std::vector<uint8_t>{});
    }
    ReadRecord(m_block_files, m_params.MessageStart(), pos, 0, MAX_BLOCK_SIZE, buffer);
    Block block = Parse<Block>(buffer, pos, "the block");
    {
        // Put the buffer back if it is the larger of the two, so the next
        // read reuses the biggest one and a large block is not allocated
        // again.
        std::lock_guard<std::mutex> lock(m_read_buffer_mutex);
        if (buffer.capacity() > m_read_buffer.capacity()) {
            m_read_buffer = std::move(buffer);
        }
    }
    const uint256 hash = block.header.GetHash();
    if (!CheckProofOfWork(hash, block.header.bits, m_params.GetConsensus())) {
        throw BlockFileError{"the block at " + Describe(pos) + " fails its proof of work"};
    }
    if (expected_hash && hash != *expected_hash) {
        throw BlockFileError{"the block at " + Describe(pos) + " is not the one expected"};
    }
    return block;
}

FlatFilePos BlockManager::WriteBlockUndo(const BlockUndo& undo, const uint256& prev_hash, int block_file, int height)
{
    AssertLockHeld(cs_main);
    if (!GetBlockFileInfo(block_file)) throw std::logic_error{"WriteBlockUndo: no such block file"};
    std::vector<uint8_t> data;
    VectorWriter{data} << undo;
    if (data.size() > std::numeric_limits<uint32_t>::max() - UNDO_DATA_DISK_OVERHEAD) {
        throw std::logic_error{"WriteBlockUndo: the undo data is too large for a file"};
    }
    const uint32_t size = static_cast<uint32_t>(data.size());
    FlatFilePos pos = FindUndoPos(block_file, size + UNDO_DATA_DISK_OVERHEAD);
    const uint256 checksum = UndoChecksum(prev_hash, data);
    WriteRecord(m_undo_files, m_params.MessageStart(), pos, data, checksum);
    pos.pos += STORAGE_HEADER_BYTES;
    // Undo data comes in the order of the chain, blocks as they arrive: once
    // the undo data of an earlier file's last block is in, that undo file
    // is complete. FindNextBlockPos finalizes one that keeps up.
    if (pos.file < m_cursor.file_num &&
        static_cast<uint32_t>(height) == FileInfo(pos.file).height_last) {
        // The undo data is written; a failed flush does not undo that.
        FlushUndoFile(pos.file, /*finalize=*/true);
    } else if (pos.file == m_cursor.file_num && height > m_cursor.undo_height) {
        m_cursor.undo_height = height;
    }
    return pos;
}

BlockUndo BlockManager::ReadBlockUndo(const FlatFilePos& pos, const uint256& prev_hash) const
{
    std::vector<uint8_t> record;
    ReadRecord(m_undo_files, m_params.MessageStart(), pos, uint256::SIZE, std::numeric_limits<uint32_t>::max(),
               record);
    const std::span<const uint8_t> data = std::span{record}.first(record.size() - uint256::SIZE);
    const uint256 checksum{std::span{record}.last<uint256::SIZE>()};
    if (UndoChecksum(prev_hash, data) != checksum) {
        throw BlockFileError{"the undo data at " + Describe(pos) + " does not match its checksum"};
    }
    return Parse<BlockUndo>(data, pos, "the undo data");
}

Block BlockManager::ReadBlock(const BlockIndex& index) const
{
    // The position comes from the index under cs_main; the block itself is
    // read without it, as Bitcoin Core's does, so the index thread and a peer
    // can read a block without holding cs_main for the read.
    const FlatFilePos pos{WITH_LOCK(cs_main, return index.GetBlockPos())};
    return ReadBlock(pos, index.GetBlockHash());
}

void BlockManager::WriteBlockUndo(const BlockUndo& undo, BlockIndex& index)
{
    AssertLockHeld(cs_main);
    if (!index.GetUndoPos().IsNull()) return;
    if (index.pprev == nullptr) throw std::logic_error{"WriteBlockUndo: the genesis block has no undo data"};
    if ((index.status & BLOCK_HAVE_DATA) == 0) throw std::logic_error{"WriteBlockUndo: the block is not on disk"};
    const FlatFilePos pos = WriteBlockUndo(undo, index.pprev->GetBlockHash(), index.file, index.height);
    index.undo_pos = pos.pos;
    index.status |= BLOCK_HAVE_UNDO;
    m_dirty_blockindex.insert(&index);
}

BlockUndo BlockManager::ReadBlockUndo(const BlockIndex& index) const
{
    // The position comes from the index under cs_main; the undo data itself
    // is read without it, as Bitcoin Core's does.
    const FlatFilePos pos{WITH_LOCK(cs_main, return index.GetUndoPos())};
    if (pos.IsNull() || index.pprev == nullptr) {
        throw BlockFileError{"the block " + index.GetBlockHash().ToHex() + " has no undo data"};
    }
    return ReadBlockUndo(pos, index.pprev->GetBlockHash());
}

bool BlockManager::FlushUndoFile(int file, bool finalize)
{
    AssertLockHeld(cs_main);
    return m_undo_files.Flush(FlatFilePos{file, FileInfo(file).undo_size}, finalize);
}

bool BlockManager::FlushChainstateBlockFile()
{
    AssertLockHeld(cs_main);
    return FlushBlockFile(m_cursor.file_num, /*finalize=*/false, /*finalize_undo=*/false);
}

bool BlockManager::FlushBlockFile(int file, bool finalize, bool finalize_undo)
{
    AssertLockHeld(cs_main);
    // Nothing is written before the first block, as in Bitcoin Core.
    if (m_blockfile_info.empty()) return true;
    if (!GetBlockFileInfo(file)) throw std::logic_error{"FlushBlockFile: no such block file"};
    bool success = m_block_files.Flush(FlatFilePos{file, FileInfo(file).size}, finalize);
    // The undo file is left alone when it may still lag behind: its last
    // undo data finalizes it.
    if (!finalize || finalize_undo) success = FlushUndoFile(file, finalize_undo) && success;
    return success;
}

// BlockTreeDB

BlockTreeDB::BlockTreeDB(const std::string& path, const DBWrapper::Options& db_options)
    : m_db{path, Unmasked(db_options)}
{
}

void BlockTreeDB::WriteBatchSync(std::span<const std::pair<int, const BlockFileInfo*>> file_info, int last_file,
                                 std::span<const BlockIndex* const> blocks)
{
    if (last_file < 0) throw std::logic_error{"BlockTreeDB: the last block file cannot be negative"};
    DBBatch batch{m_db};
    for (const auto& [file, info] : file_info) {
        batch.Write(AsChars(DBKey(DB_BLOCK_FILES, int32_t{file})), AsChars(DBValue(*info)));
    }
    batch.Write(AsChars(DBKey(DB_LAST_BLOCK)), AsChars(DBValue(int32_t{last_file})));
    for (const BlockIndex* block : blocks) {
        batch.Write(AsChars(DBKey(DB_BLOCK_INDEX, block->GetBlockHash())), AsChars(DBValue(DiskBlockIndex{*block})));
    }
    m_db.WriteBatch(batch, /*sync=*/true);
}

std::optional<BlockFileInfo> BlockTreeDB::ReadBlockFileInfo(int file) const
{
    std::string value;
    if (!m_db.Read(AsChars(DBKey(DB_BLOCK_FILES, int32_t{file})), value)) return std::nullopt;
    return ParseDBValue<BlockFileInfo>(value, "the info of block file " + std::to_string(file));
}

std::optional<int> BlockTreeDB::ReadLastBlockFile() const
{
    std::string value;
    if (!m_db.Read(AsChars(DBKey(DB_LAST_BLOCK)), value)) return std::nullopt;
    const int32_t last_file = ParseDBValue<int32_t>(value, "the last block file");
    if (last_file < 0) throw DBError{"block index database: the last block file is negative"};
    return last_file;
}

void BlockTreeDB::WriteReindexing(bool reindexing)
{
    if (reindexing) {
        m_db.Write(AsChars(DBKey(DB_REINDEX_FLAG)), "1");
    } else {
        m_db.Erase(AsChars(DBKey(DB_REINDEX_FLAG)));
    }
}

bool BlockTreeDB::IsReindexing() const
{
    std::string value;
    if (!m_db.Read(AsChars(DBKey(DB_REINDEX_FLAG)), value)) return false;
    if (value != "1") throw DBError{"block index database: the reindex flag is not '1'"};
    return true;
}

void BlockTreeDB::WriteFlag(std::string_view name, bool value)
{
    m_db.Write(AsChars(DBKey(DB_FLAG, std::string{name})), value ? "1" : "0");
}

std::optional<bool> BlockTreeDB::ReadFlag(std::string_view name) const
{
    std::string value;
    if (!m_db.Read(AsChars(DBKey(DB_FLAG, std::string{name})), value)) return std::nullopt;
    return ParseDBFlag(value, "the flag " + std::string{name});
}

void BlockTreeDB::LoadBlockIndexGuts(const consensus::Params& params,
                                     const std::function<BlockIndex*(const uint256&)>& insert_block_index) const
{
    const std::vector<uint8_t> prefix = DBKey(DB_BLOCK_INDEX);
    DBIterator iter = m_db.MakeIterator();
    for (iter.Seek(AsChars(prefix)); iter.Valid() && iter.Key().starts_with(AsChars(prefix)); iter.Next()) {
        uint256 hash;
        try {
            SpanReader reader{AsBytes(iter.Key())};
            uint8_t key_prefix{0};
            reader >> key_prefix >> hash;
            if (!reader.empty()) throw DeserializeError{"bytes left over"};
        } catch (const DeserializeError& e) {
            throw DBError{std::string{"block index database: a block's key does not parse: "} + e.what()};
        }
        const std::string what = "the block " + hash.ToHex();
        const DiskBlockIndex disk = ParseDBValue<DiskBlockIndex>(iter.Value(), what);
        if (disk.ConstructBlockHash() != hash) throw DBError{"block index database: " + what + " holds another block"};
        if (!KnownStatus(disk.status)) throw DBError{"block index database: " + what + " has an unknown status"};
        if (!CheckProofOfWork(hash, disk.bits, params)) {
            throw DBError{"block index database: " + what + " fails its proof of work"};
        }

        BlockIndex* block = insert_block_index(hash);
        block->pprev = insert_block_index(disk.hash_prev);
        block->height = disk.height;
        block->status = disk.status;
        block->file = disk.file;
        block->data_pos = disk.data_pos;
        block->undo_pos = disk.undo_pos;
        block->tx_count = disk.tx_count;
        block->version = disk.version;
        block->merkle_root = disk.merkle_root;
        block->time = disk.time;
        block->bits = disk.bits;
        block->nonce = disk.nonce;
    }
}

} // namespace flow::node
