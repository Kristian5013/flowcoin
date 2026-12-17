// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <node/blockstorage.h>

#include <consensus/consensus.h>
#include <crypto/sha3.h>
#include <hash.h>
#include <pow.h>
#include <random.h>
#include <serialize.h>
#include <streams.h>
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
    if ((status & ~uint32_t{BLOCK_VALID_MASK | BLOCK_HAVE_MASK | BLOCK_FAILED_MASK}) != 0) return false;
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
std::vector<uint8_t> ReadRecord(const FlatFileSeq& files, const MessageStartChars& message_start,
                                const FlatFilePos& data_pos, size_t trailer, uint64_t max_size)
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
        std::vector<uint8_t> data(size + trailer);
        file.read(data);
        return data;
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

BlockManager::BlockManager(const ChainParams& params, Options options)
    : m_params{params}, m_opts{std::move(options)}, m_obfuscation{InitXorKey(m_opts.blocks_dir, m_opts.use_xor)},
      m_block_files{m_opts.blocks_dir, "blk", BLOCKFILE_CHUNK_SIZE, m_obfuscation},
      m_undo_files{m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE, m_obfuscation}
{
}

const BlockFileInfo* BlockManager::GetBlockFileInfo(int file) const
{
    if (file < 0 || file > MaxBlockfileNum()) return nullptr;
    return &FileInfo(file);
}

FlatFilePos BlockManager::FindNextBlockPos(uint32_t add_size, int height, uint64_t time)
{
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
    return pos;
}

FlatFilePos BlockManager::FindUndoPos(int file, uint32_t add_size)
{
    BlockFileInfo& info = FileInfo(file);
    if (uint64_t{info.undo_size} + add_size > std::numeric_limits<uint32_t>::max()) {
        throw BlockFileError{"undo file " + std::to_string(file) + " is full"};
    }
    const FlatFilePos pos{file, info.undo_size};
    bool out_of_space{false};
    m_undo_files.Allocate(pos, add_size, out_of_space);
    if (out_of_space) throw BlockFileError{"the disk is too full for undo file " + std::to_string(file)};
    info.undo_size += add_size;
    return pos;
}

FlatFilePos BlockManager::WriteBlock(const Block& block, int height)
{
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
    return ReadRecord(m_block_files, m_params.MessageStart(), pos, 0, MAX_BLOCK_SIZE);
}

Block BlockManager::ReadBlock(const FlatFilePos& pos, const std::optional<uint256>& expected_hash) const
{
    Block block = Parse<Block>(ReadRawBlock(pos), pos, "the block");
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
    const std::vector<uint8_t> record =
        ReadRecord(m_undo_files, m_params.MessageStart(), pos, uint256::SIZE, std::numeric_limits<uint32_t>::max());
    const std::span<const uint8_t> data = std::span{record}.first(record.size() - uint256::SIZE);
    const uint256 checksum{std::span{record}.last<uint256::SIZE>()};
    if (UndoChecksum(prev_hash, data) != checksum) {
        throw BlockFileError{"the undo data at " + Describe(pos) + " does not match its checksum"};
    }
    return Parse<BlockUndo>(data, pos, "the undo data");
}

bool BlockManager::FlushUndoFile(int file, bool finalize)
{
    return m_undo_files.Flush(FlatFilePos{file, FileInfo(file).undo_size}, finalize);
}

bool BlockManager::FlushBlockFile(int file, bool finalize, bool finalize_undo)
{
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
