// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Numbered files that data is appended to, after Bitcoin Core's flatfile.h:
// the block files and the undo files (doc/SPEC.md, section 4).

#ifndef FLOWCOIN_FLATFILE_H
#define FLOWCOIN_FLATFILE_H

#include <streams.h>
#include <util/obfuscation.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>

namespace flow {

/** A position in a sequence of flat files: the number of the file and the
 *  offset in it. The null position, file -1, names no file. */
struct FlatFilePos {
    int file{-1};
    uint32_t pos{0};

    FlatFilePos() = default;
    FlatFilePos(int file_in, uint32_t pos_in) noexcept : file{file_in}, pos{pos_in} {}

    bool IsNull() const noexcept { return file == -1; }
    friend bool operator==(const FlatFilePos&, const FlatFilePos&) = default;
};

/**
 * Files in one directory named by a prefix and a number of at least five
 * digits, such as blk00000.dat, after Bitcoin Core's FlatFileSeq. A file
 * grows in whole chunks allocated ahead of its data, and is cut back to its
 * data when it is finalized. With a key that masks anything, the data is
 * masked with it by its position in the file; the sequence holds the key,
 * so that its files are not opened without it.
 */
class FlatFileSeq
{
public:
    /** Throws std::invalid_argument for a chunk_size of 0. */
    FlatFileSeq(std::filesystem::path dir, std::string_view prefix, size_t chunk_size,
                const Obfuscation& obfuscation = {});

    std::filesystem::path FileName(const FlatFilePos& pos) const;
    /** The file of pos, at pos.pos. Unless read_only, a missing file is
     *  created, and its directory with it. A null file when it cannot be
     *  opened, or pos is null. */
    AutoFile Open(const FlatFilePos& pos, bool read_only = false) const;
    /** Grow the file of pos in whole chunks so that add_size bytes from
     *  pos.pos fit, when they do not yet: the bytes allocated, 0 when none
     *  were needed or the file could not be opened. With out_of_space, the
     *  disk has no room for them and nothing is allocated. Throws
     *  std::filesystem::filesystem_error when the free space cannot be
     *  found, as when the directory does not exist. */
    size_t Allocate(const FlatFilePos& pos, size_t add_size, bool& out_of_space) const;
    /** Commit the file of pos to stable storage, after cutting it to pos.pos
     *  if finalize. False on failure. */
    bool Flush(const FlatFilePos& pos, bool finalize = false) const;

private:
    std::FILE* OpenFile(const FlatFilePos& pos, bool read_only) const;

    const std::filesystem::path m_dir;
    const std::string m_prefix;
    const size_t m_chunk_size;
    const Obfuscation m_obfuscation;
};

} // namespace flow

#endif // FLOWCOIN_FLATFILE_H
