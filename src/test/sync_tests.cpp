// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Lock tests (sync.h), after Bitcoin Core's sync_tests and reverselock_tests:
// two locks taken the other way round, a Mutex taken again by the thread that
// holds it, and a lock let go that is not the one taken last, each stopped
// under DEBUG_LOCKORDER with the records of the locks left as they were, and
// aborting unless a test asks for an exception; a RecursiveMutex taken
// again; reverse locks; TRY_LOCK and WITH_LOCK; threads counting under one
// lock; the orders of a mutex forgotten when it goes; and AssertLockHeld and
// AssertLockNotHeld.

#include <test/util/framework.h>

#include <sync.h>

#include <array>
#include <atomic>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <memory>
#include <new>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

using namespace flow;

namespace {

template <typename MutexType>
void CheckPotentialDeadlock(MutexType& mutex1, MutexType& mutex2)
{
    {
        LOCK2(mutex1, mutex2);
    }
    FLOW_CHECK(LockStackEmpty());
    bool thrown = false;
    try {
        LOCK2(mutex2, mutex1);
    } catch (const std::logic_error& e) {
        thrown = true;
        FLOW_CHECK(std::string_view{e.what()} == "potential deadlock detected: mutex1 -> mutex2 -> mutex1");
    }
    FLOW_CHECK(LockStackEmpty());
#ifdef DEBUG_LOCKORDER
    FLOW_CHECK(thrown);
#else
    FLOW_CHECK(!thrown);
#endif
}

/** Whether another thread can take mutex now. */
bool FreeElsewhere(Mutex& mutex)
{
    bool taken = false;
    std::thread other{[&] {
        TRY_LOCK(mutex, attempt);
        taken = static_cast<bool>(attempt);
    }};
    other.join();
    return taken;
}

#ifdef DEBUG_LOCKORDER
/** While it lives, the checks throw rather than abort. */
class NoAbort
{
public:
    NoAbort() : m_previous{g_debug_lockorder_abort} { g_debug_lockorder_abort = false; }
    ~NoAbort() { g_debug_lockorder_abort = m_previous; }
    NoAbort(const NoAbort&) = delete;
    NoAbort& operator=(const NoAbort&) = delete;

private:
    bool m_previous;
};

/** Whether f throws std::logic_error with the message given. */
template <typename F>
bool ThrowsLogicError(F&& f, std::string_view message)
{
    try {
        f();
    } catch (const std::logic_error& e) {
        return std::string_view{e.what()} == message;
    }
    return false;
}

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

// Helpers that break the rules on purpose, kept from Clang's analysis.

/** Take mutex, which the caller may hold. */
template <typename MutexType>
void LockAgain(MutexType& mutex) NO_THREAD_SAFETY_ANALYSIS
{
    LOCK(mutex);
}

void CheckHeld(Mutex& mutex) NO_THREAD_SAFETY_ANALYSIS { AssertLockHeld(mutex); }

void CheckNotHeld(Mutex& mutex) NO_THREAD_SAFETY_ANALYSIS { AssertLockNotHeld(mutex); }
#endif // DEBUG_LOCKORDER

} // namespace

FLOW_TEST(sync, potential_deadlock)
{
    // Twice each, so that the records the first exception left are checked
    // too.
#ifdef DEBUG_LOCKORDER
    const NoAbort no_abort;
#endif
    RecursiveMutex rmutex1, rmutex2;
    CheckPotentialDeadlock(rmutex1, rmutex2);
    CheckPotentialDeadlock(rmutex1, rmutex2);
    Mutex mutex1, mutex2;
    CheckPotentialDeadlock(mutex1, mutex2);
    CheckPotentialDeadlock(mutex1, mutex2);
}

#ifdef DEBUG_LOCKORDER
FLOW_TEST(sync, double_lock)
{
    // A Mutex taken again by the thread that holds it, which would be
    // undefined behaviour, is stopped before it is taken; a RecursiveMutex is
    // taken again.
    {
        const NoAbort no_abort;
        Mutex mutex;
        {
            LOCK(mutex);
            FLOW_CHECK(ThrowsLogicError([&] { LockAgain(mutex); }, "double lock detected"));
        }
        FLOW_CHECK(LockStackEmpty());
    }
    RecursiveMutex rmutex;
    Mutex other;
    {
        LOCK(rmutex);
        LockAgain(rmutex);
        AssertLockHeld(rmutex);
        // Nor is it a potential deadlock to take it again with a lock taken
        // after it held: a lock held already cannot deadlock.
        LOCK(other);
        LockAgain(rmutex);
    }
    FLOW_CHECK(LockStackEmpty());
}

FLOW_TEST(sync, failures_abort)
{
    // Unless a test asks for an exception, a failed check aborts.
    FLOW_CHECK(g_debug_lockorder_abort);
    Mutex mutex1, mutex2;
    {
        LOCK2(mutex1, mutex2);
    }
    FLOW_CHECK(Aborts([&] { LOCK2(mutex2, mutex1); }));
    FLOW_CHECK(Aborts([&] {
        LOCK(mutex1);
        LockAgain(mutex1);
    }));
    FLOW_CHECK(Aborts([&] {
        WAIT_LOCK(mutex1, lock1);
        LOCK(mutex2);
        REVERSE_LOCK(lock1, mutex1);
    }));
    FLOW_CHECK(Aborts([&] { CheckHeld(mutex1); }));
    FLOW_CHECK(Aborts([&] {
        LOCK(mutex1);
        CheckNotHeld(mutex1);
    }));
    FLOW_CHECK(!Aborts([&] {
        LOCK(mutex1);
        CheckHeld(mutex1);
        CheckNotHeld(mutex2);
    }));
}

FLOW_TEST(sync, orders_forgotten)
{
    // A mutex made again at the address of one that went starts afresh, the
    // first of a pair or the second: the order the pair was taken in went
    // with it. The records are sorted by address, and the order of a pair at
    // lower addresses, which comes first in them, stays; later members of a
    // struct lie at higher addresses.
    const NoAbort no_abort;
    struct {
        Mutex below1, below2;
        alignas(Mutex) std::array<std::byte, sizeof(Mutex)> storage;
        Mutex kept;
    } m;
    {
        LOCK2(m.below1, m.below2);
    }
    Mutex& kept = m.kept;
    for (const bool kept_first : {true, false}) {
        for (int round = 0; round < 2; ++round) {
            Mutex* again = new (m.storage.data()) Mutex;
            const bool forward = round == 0;
            bool thrown = false;
            try {
                if (forward == kept_first) {
                    LOCK2(kept, *again);
                } else {
                    LOCK2(*again, kept);
                }
            } catch (const std::logic_error&) {
                thrown = true;
            }
            FLOW_CHECK(!thrown);
            std::destroy_at(again);
        }
    }
    // Kept alive, the pairs' orders stand.
    FLOW_CHECK(ThrowsLogicError([&] { LOCK2(m.below2, m.below1); },
                                "potential deadlock detected: m.below1 -> m.below2 -> m.below1"));
    Mutex other;
    {
        LOCK2(kept, other);
    }
    FLOW_CHECK(ThrowsLogicError([&] { LOCK2(other, kept); }, "potential deadlock detected: kept -> other -> kept"));
}
#endif // DEBUG_LOCKORDER

FLOW_TEST(sync, reverse_lock)
{
    // Two locks let go for a scope, the one taken last first, and taken back
    // at its end. While let go, a lock keeps no mutex, so that it cannot be
    // taken again by mistake.
    Mutex mutex2;
    Mutex mutex;
    WAIT_LOCK(mutex2, lock2);
    WAIT_LOCK(mutex, lock);
    FLOW_CHECK(!FreeElsewhere(mutex) && !FreeElsewhere(mutex2));
    {
        REVERSE_LOCK(lock, mutex);
        FLOW_CHECK(!lock.owns_lock() && lock.mutex() == nullptr);
        REVERSE_LOCK(lock2, mutex2);
        FLOW_CHECK(!lock2.owns_lock() && lock2.mutex() == nullptr);
        FLOW_CHECK(FreeElsewhere(mutex) && FreeElsewhere(mutex2));
    }
    FLOW_CHECK(lock.owns_lock() && lock2.owns_lock());
    FLOW_CHECK(!FreeElsewhere(mutex) && !FreeElsewhere(mutex2));
}

FLOW_TEST(sync, reverse_lock_errors)
{
    Mutex mutex2;
    Mutex mutex;
    WAIT_LOCK(mutex2, lock2);
    WAIT_LOCK(mutex, lock);
#ifdef DEBUG_LOCKORDER
    {
        // Only the lock taken last can be let go.
        const NoAbort no_abort;
        FLOW_CHECK(ThrowsLogicError([&] { REVERSE_LOCK(lock2, mutex2); },
                                    "mutex2 was not most recent critical section locked"));
        FLOW_CHECK(lock2.owns_lock());
    }
#endif
    // A lock that is not held cannot be let go.
    lock.unlock();
    FLOW_CHECK(!lock.owns_lock());
    bool failed = false;
    try {
        REVERSE_LOCK(lock, mutex);
    } catch (...) {
        failed = true;
    }
    FLOW_CHECK(failed && !lock.owns_lock());
    // Taken again, it is let go and taken back.
    lock.lock();
    FLOW_CHECK(lock.owns_lock());
    {
        REVERSE_LOCK(lock, mutex);
        FLOW_CHECK(!lock.owns_lock());
    }
    FLOW_CHECK(lock.owns_lock());
}

#ifdef DEBUG_LOCKORDER
FLOW_TEST(sync, reverse_lock_keeps_the_name)
{
    // A lock taken back is recorded under the name it was first taken with,
    // not the one REVERSE_LOCK gives, and a later report gives that name.
    const NoAbort no_abort;
    Mutex mutex1, mutex2;
    {
        LOCK2(mutex1, mutex2);
    }
    Mutex& alias = mutex2;
    WAIT_LOCK(alias, lock);
    {
        REVERSE_LOCK(lock, mutex2);
    }
    FLOW_CHECK(ThrowsLogicError([&] { LOCK(mutex1); }, "potential deadlock detected: mutex1 -> alias -> mutex1"));
}
#endif

FLOW_TEST(sync, try_lock)
{
    // TRY_LOCK fails while another thread holds the lock, and leaves no
    // record, nor takes one away as it goes; it succeeds once the lock is
    // free.
    Mutex mutex, other;
    std::atomic<bool> held{false}, release{false};
    std::thread holder{[&] {
        LOCK(mutex);
        held = true;
        while (!release) std::this_thread::yield();
    }};
    while (!held) std::this_thread::yield();
    {
        TRY_LOCK(mutex, attempt);
        FLOW_CHECK(!attempt);
        FLOW_CHECK(LockStackEmpty());
    }
    {
        LOCK(other);
        {
            TRY_LOCK(mutex, attempt);
            FLOW_CHECK(!attempt);
        }
#ifdef DEBUG_LOCKORDER
        FLOW_CHECK(!LockStackEmpty());
#endif
    }
    FLOW_CHECK(LockStackEmpty());
    release = true;
    holder.join();
    {
        TRY_LOCK(mutex, attempt);
        FLOW_CHECK(static_cast<bool>(attempt));
    }
    FLOW_CHECK(LockStackEmpty());
}

FLOW_TEST(sync, with_lock)
{
    // WITH_LOCK holds the lock while the code runs, and gives what it
    // returns.
    Mutex mutex;
    FLOW_CHECK(!WITH_LOCK(mutex, return FreeElsewhere(mutex)));
    FLOW_CHECK(FreeElsewhere(mutex));
    FLOW_CHECK_EQUAL(WITH_LOCK(mutex, return 7), 7);
    FLOW_CHECK(LockStackEmpty());
}

FLOW_TEST(sync, threads)
{
    // Threads counting under one lock lose no count, and WITH_LOCK reads it.
    struct Counter {
        Mutex mutex;
        int count GUARDED_BY(mutex){0};
    } counter;
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 10'000; ++i) {
                LOCK(counter.mutex);
                ++counter.count;
            }
        });
    }
    for (std::thread& thread : threads) thread.join();
    FLOW_CHECK_EQUAL(WITH_LOCK(counter.mutex, return counter.count), 40'000);
    FLOW_CHECK(LockStackEmpty());
}
