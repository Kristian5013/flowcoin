// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// A temporary directory for a test's database.

#ifndef FLOWCOIN_TEST_UTIL_TEMPDIR_H
#define FLOWCOIN_TEST_UTIL_TEMPDIR_H

#include <filesystem>
#include <string>
#include <string_view>

#include <unistd.h>

namespace flow::test {

/** A directory of its own under the temporary directory, removed on scope
 *  exit, so that no test sees another's database. Its name carries the
 *  process id, so that two test runs at once, of two builds, do not meet. */
class TempDir
{
public:
    explicit TempDir(std::string_view name)
    {
        static int counter = 0;
        m_path = std::filesystem::temp_directory_path() /
                 (std::string{name} + "_" + std::to_string(::getpid()) + "_" + std::to_string(counter++));
        std::filesystem::create_directories(m_path);
    }
    ~TempDir() { std::filesystem::remove_all(m_path); }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    const std::string& Path() const { return m_path; }

private:
    std::string m_path;
};

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_TEMPDIR_H
