// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <streams.h>

#include <util/fs_helpers.h>

#include <algorithm>
#include <array>
#include <ios>
#include <string>
#include <utility>

namespace flow {

namespace {

// A masked write copies and masks this many bytes at a time.
constexpr size_t MASK_BUFFER_SIZE{1u << 16};

[[noreturn]] void Fail(const char* what, const char* why)
{
    throw std::ios_base::failure{std::string{"AutoFile::"} + what + ": " + why};
}

} // namespace

AutoFile::AutoFile(std::FILE* file, const Obfuscation& obfuscation) : m_file{file}, m_obfuscation{obfuscation}
{
    if (m_file) {
        const off_t position = ftello(m_file);
        if (position >= 0) m_position = position;
    }
}

AutoFile::~AutoFile() { fclose(); }

int AutoFile::fclose() noexcept
{
    if (!m_file) return 0;
    return std::fclose(std::exchange(m_file, nullptr));
}

void AutoFile::CheckMasking(const char* what) const
{
    if (!m_file) Fail(what, "the file is null");
    if (m_obfuscation && !m_position) Fail(what, "the position, which the mask needs, is unknown");
}

void AutoFile::read(std::span<uint8_t> out)
{
    CheckMasking("read");
    const size_t got = std::fread(out.data(), 1, out.size(), m_file);
    if (m_obfuscation) m_obfuscation(out.first(got), static_cast<size_t>(*m_position));
    if (m_position) *m_position += static_cast<int64_t>(got);
    if (got != out.size()) Fail("read", std::feof(m_file) ? "end of file" : "fread failed");
}

void AutoFile::ignore(size_t n)
{
    if (!m_file) Fail("ignore", "the file is null");
    std::array<uint8_t, 4096> sink;
    while (n > 0) {
        const size_t now = std::min(n, sink.size());
        const size_t got = std::fread(sink.data(), 1, now, m_file);
        if (m_position) *m_position += static_cast<int64_t>(got);
        if (got != now) Fail("ignore", std::feof(m_file) ? "end of file" : "fread failed");
        n -= now;
    }
}

void AutoFile::write(std::span<const uint8_t> bytes)
{
    CheckMasking("write");
    if (!m_obfuscation) {
        const size_t put = std::fwrite(bytes.data(), 1, bytes.size(), m_file);
        if (m_position) *m_position += static_cast<int64_t>(put);
        if (put != bytes.size()) Fail("write", "fwrite failed");
        return;
    }
    if (m_buffer.empty()) m_buffer.resize(MASK_BUFFER_SIZE);
    while (!bytes.empty()) {
        const std::span<uint8_t> piece = std::span{m_buffer}.first(std::min(bytes.size(), m_buffer.size()));
        std::copy_n(bytes.begin(), piece.size(), piece.begin());
        m_obfuscation(piece, static_cast<size_t>(*m_position));
        const size_t put = std::fwrite(piece.data(), 1, piece.size(), m_file);
        *m_position += static_cast<int64_t>(put);
        if (put != piece.size()) Fail("write", "fwrite failed");
        bytes = bytes.subspan(piece.size());
    }
}

void AutoFile::seek(int64_t offset, int origin)
{
    if (!m_file) Fail("seek", "the file is null");
    if (fseeko(m_file, static_cast<off_t>(offset), origin) != 0) Fail("seek", "fseek failed");
    if (origin == SEEK_SET) {
        m_position = offset;
    } else if (origin == SEEK_CUR && m_position) {
        *m_position += offset;
    } else {
        const off_t position = ftello(m_file);
        if (position < 0) Fail("seek", "ftell failed");
        m_position = position;
    }
}

int64_t AutoFile::tell() const
{
    if (!m_file) Fail("tell", "the file is null");
    if (!m_position) Fail("tell", "the position is unknown");
    return *m_position;
}

bool AutoFile::Commit()
{
    if (!m_file) Fail("Commit", "the file is null");
    return FileCommit(m_file);
}

bool AutoFile::Truncate(uint64_t size)
{
    if (!m_file) Fail("Truncate", "the file is null");
    return TruncateFile(m_file, size);
}

} // namespace flow
