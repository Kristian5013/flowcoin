// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <util/fs_helpers.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>

#include <fcntl.h>
#include <unistd.h>

namespace flow {

bool FileCommit(std::FILE* file)
{
    if (std::fflush(file) != 0) return false;
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    if (fcntl(fileno(file), F_FULLFSYNC, 0) == -1) return false;
#elif defined(__linux__)
    if (fdatasync(fileno(file)) != 0 && errno != EINVAL) return false;
#else
    if (fsync(fileno(file)) != 0 && errno != EINVAL) return false;
#endif
    return true;
}

void DirectoryCommit(const std::filesystem::path& dir)
{
    const int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd == -1) return;
    fsync(fd);
    close(fd);
}

bool TruncateFile(std::FILE* file, uint64_t length)
{
    if (std::fflush(file) != 0) return false;
    return ftruncate(fileno(file), static_cast<off_t>(length)) == 0;
}

void AllocateFileRange(std::FILE* file, uint64_t offset, uint64_t length)
{
#if defined(__linux__)
    // glibc writes the zeros itself where the file system cannot allocate,
    // so a failure here is a real one, out of space or past the largest
    // file, and writing zeros after it, as Bitcoin Core does, would only
    // fill the disk.
    posix_fallocate(fileno(file), static_cast<off_t>(offset), static_cast<off_t>(length));
#else
    // Without posix_fallocate the zeros are written out.
    static constexpr std::array<char, 65536> ZEROS{};
    if (fseeko(file, static_cast<off_t>(offset), SEEK_SET) != 0) return;
    while (length > 0) {
        const size_t now = static_cast<size_t>(std::min<uint64_t>(length, ZEROS.size()));
        if (std::fwrite(ZEROS.data(), 1, now, file) != now) return;
        length -= now;
    }
#endif
}

bool CheckDiskSpace(const std::filesystem::path& dir, uint64_t additional_bytes)
{
    constexpr uint64_t MIN_DISK_SPACE{50u << 20};
    const uint64_t available = std::filesystem::space(dir).available;
    return available >= MIN_DISK_SPACE && available - MIN_DISK_SPACE >= additional_bytes;
}

} // namespace flow
