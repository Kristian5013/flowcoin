// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Running a check that should abort, such as an assert, in a child process.

#ifndef FLOWCOIN_TEST_UTIL_ABORT_H
#define FLOWCOIN_TEST_UTIL_ABORT_H

#include <csignal>
#include <cstdio>

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

namespace flow::test {

/** Whether f, run in a child process, aborts. */
template <typename F>
bool Aborts(F&& f)
{
    std::fflush(nullptr);
    const pid_t pid = fork();
    if (pid == 0) {
        // Keep the child's report of the failure out of the test's output,
        // and the child out of the tests that follow, whatever f does. Nor
        // should its abort leave a core dump: Linux hands one to a program
        // such as systemd-coredump whatever RLIMIT_CORE says, unless the
        // process is not dumpable.
        const rlimit no_core{0, 0};
        setrlimit(RLIMIT_CORE, &no_core);
#ifdef __linux__
        prctl(PR_SET_DUMPABLE, 0);
#endif
        if (std::freopen("/dev/null", "w", stderr) == nullptr) _exit(2);
        try {
            f();
        } catch (...) {
            _exit(1);
        }
        _exit(0);
    }
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

} // namespace flow::test

#endif // FLOWCOIN_TEST_UTIL_ABORT_H
