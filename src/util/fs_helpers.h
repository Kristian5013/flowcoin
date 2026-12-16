// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Committing, cutting and growing files, after Bitcoin Core's
// util/fs_helpers.h, for the block files (doc/SPEC.md, section 4).

#ifndef FLOWCOIN_UTIL_FS_HELPERS_H
#define FLOWCOIN_UTIL_FS_HELPERS_H

#include <cstdint>
#include <cstdio>
#include <filesystem>

namespace flow {

/** Write file's buffered data through to stable storage: fflush, then
 *  fdatasync, or F_FULLFSYNC on macOS, whose fsync leaves the data in the
 *  drive's cache. False when either fails; a file system that cannot sync
 *  at all (EINVAL) counts as done, as in Bitcoin Core. */
bool FileCommit(std::FILE* file);

/** Commit a directory's entries, so that a file just created in it is still
 *  there after a crash. Best effort, as in Bitcoin Core. */
void DirectoryCommit(const std::filesystem::path& dir);

/** Cut the file to length bytes, after writing out what stdio holds of it.
 *  False on failure. */
bool TruncateFile(std::FILE* file, uint64_t length);

/** Reserve the length bytes at offset, which read as zeros, so that a file
 *  appended to piece by piece is laid out in one go. Advisory only: a
 *  failure is ignored, as in Bitcoin Core. Where there is no
 *  posix_fallocate the zeros are written, which moves the file's position. */
void AllocateFileRange(std::FILE* file, uint64_t offset, uint64_t length);

/** Whether the file system of dir has additional_bytes free on top of 50 MiB
 *  kept for everything else, as Bitcoin Core keeps. Throws
 *  std::filesystem::filesystem_error when it cannot tell. */
bool CheckDiskSpace(const std::filesystem::path& dir, uint64_t additional_bytes = 0);

} // namespace flow

#endif // FLOWCOIN_UTIL_FS_HELPERS_H
