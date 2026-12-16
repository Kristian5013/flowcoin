// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <flatfile.h>

#include <util/fs_helpers.h>

#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace flow {

FlatFileSeq::FlatFileSeq(std::filesystem::path dir, std::string_view prefix, size_t chunk_size,
                         const Obfuscation& obfuscation)
    : m_dir{std::move(dir)}, m_prefix{prefix}, m_chunk_size{chunk_size}, m_obfuscation{obfuscation}
{
    if (chunk_size == 0) throw std::invalid_argument{"FlatFileSeq: the chunk size must be positive"};
}

std::filesystem::path FlatFileSeq::FileName(const FlatFilePos& pos) const
{
    return m_dir / std::format("{}{:05}.dat", m_prefix, pos.file);
}

std::FILE* FlatFileSeq::OpenFile(const FlatFilePos& pos, bool read_only) const
{
    if (pos.IsNull()) return nullptr;
    const std::filesystem::path path = FileName(pos);
    std::FILE* file{nullptr};
    if (read_only) {
        file = std::fopen(path.c_str(), "rb");
    } else {
        // A directory that cannot be made shows as the fopen failing.
        std::error_code ec;
        std::filesystem::create_directories(m_dir, ec);
        file = std::fopen(path.c_str(), "rb+");
        if (!file) file = std::fopen(path.c_str(), "wb+");
    }
    if (!file) return nullptr;
    if (pos.pos != 0 && fseeko(file, pos.pos, SEEK_SET) != 0) {
        std::fclose(file);
        return nullptr;
    }
    return file;
}

AutoFile FlatFileSeq::Open(const FlatFilePos& pos, bool read_only) const
{
    return AutoFile{OpenFile(pos, read_only), m_obfuscation};
}

size_t FlatFileSeq::Allocate(const FlatFilePos& pos, size_t add_size, bool& out_of_space) const
{
    out_of_space = false;
    const uint64_t old_chunks = (uint64_t{pos.pos} + m_chunk_size - 1) / m_chunk_size;
    const uint64_t new_chunks = (uint64_t{pos.pos} + add_size + m_chunk_size - 1) / m_chunk_size;
    if (new_chunks <= old_chunks) return 0;
    const uint64_t inc_size = new_chunks * m_chunk_size - pos.pos;
    if (!CheckDiskSpace(m_dir, inc_size)) {
        out_of_space = true;
        return 0;
    }
    std::FILE* file = OpenFile(pos, /*read_only=*/false);
    if (!file) return 0;
    AllocateFileRange(file, pos.pos, inc_size);
    if (std::fclose(file) != 0) return 0;
    return inc_size;
}

bool FlatFileSeq::Flush(const FlatFilePos& pos, bool finalize) const
{
    // Nothing is read or written, so the file is opened at its start.
    AutoFile file{OpenFile(FlatFilePos{pos.file, 0}, /*read_only=*/false)};
    if (file.IsNull()) return false;
    if (finalize && !file.Truncate(pos.pos)) return false;
    if (!file.Commit()) return false;
    DirectoryCommit(m_dir);
    return file.fclose() == 0;
}

} // namespace flow
