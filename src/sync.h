// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

// Mutexes and locks, after Bitcoin Core's sync.h: annotated for Clang's thread
// safety analysis (threadsafety.h) and, in builds with DEBUG_LOCKORDER,
// checked as they are taken: a thread that takes two locks in the opposite
// order to an earlier one, which could deadlock, or a Mutex it already holds,
// is stopped. A member a mutex guards is declared GUARDED_BY it, and a
// function that needs it held EXCLUSIVE_LOCKS_REQUIRED it; LOCK takes it for
// the rest of the scope:
//
//     Mutex m_mutex;
//     int m_count GUARDED_BY(m_mutex){0};
//     void Add() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) { LOCK(m_mutex); ++m_count; }

#ifndef FLOWCOIN_SYNC_H
#define FLOWCOIN_SYNC_H

#include <threadsafety.h>
#include <util/macros.h>

#include <mutex>
#include <string>
#include <type_traits>

namespace flow {

#ifdef DEBUG_LOCKORDER
/** Record that the current thread takes the mutex cs, named name at
 *  file:line, and check it against the orders locks were taken in before: a
 *  pair of locks taken the other way round, a potential deadlock, or a Mutex
 *  that the thread holds already aborts, or throws std::logic_error while
 *  g_debug_lockorder_abort is false. */
template <typename MutexType>
void EnterCritical(const char* name, const char* file, int line, MutexType* cs, bool try_lock = false);
/** Record that the current thread let go of the lock it took last. */
void LeaveCritical();
/** Check that cs is the lock the current thread took last, and set lock_name
 *  to its name, before a reverse lock lets go of it; it is not, as above. */
void CheckLastCritical(void* cs, std::string& lock_name, const char* guard_name, const char* file, int line);
/** Abort unless the current thread holds cs. */
template <typename MutexType>
void AssertLockHeldInternal(const char* name, const char* file, int line, MutexType* cs) EXCLUSIVE_LOCKS_REQUIRED(cs);
/** Abort if the current thread holds cs. */
template <typename MutexType>
void AssertLockNotHeldInternal(const char* name, const char* file, int line, MutexType* cs) LOCKS_EXCLUDED(cs);
/** Forget the orders cs was taken in, as it goes, so that a mutex made
 *  later at its address starts afresh. */
void DeleteLock(void* cs);
/** Whether the current thread holds no lock. */
bool LockStackEmpty();
/** Whether a failure of the checks aborts, as it does unless a test clears
 *  this to catch the std::logic_error instead. */
extern bool g_debug_lockorder_abort;
#else
template <typename MutexType>
inline void EnterCritical(const char*, const char*, int, MutexType*, bool = false)
{
}
inline void LeaveCritical() {}
inline void CheckLastCritical(void*, std::string&, const char*, const char*, int) {}
template <typename MutexType>
inline void AssertLockHeldInternal(const char*, const char*, int, [[maybe_unused]] MutexType* cs)
    EXCLUSIVE_LOCKS_REQUIRED(cs)
{
}
template <typename MutexType>
inline void AssertLockNotHeldInternal(const char*, const char*, int, [[maybe_unused]] MutexType* cs)
    LOCKS_EXCLUDED(cs)
{
}
inline void DeleteLock(void*) {}
inline bool LockStackEmpty() { return true; }
#endif // DEBUG_LOCKORDER

/** A standard mutex with the annotations of threadsafety.h, whose lock
 *  orders are forgotten when it goes. */
template <typename Parent>
class LOCKABLE AnnotatedMixin : public Parent
{
public:
    ~AnnotatedMixin() { DeleteLock(static_cast<void*>(this)); }

    void lock() EXCLUSIVE_LOCK_FUNCTION() { Parent::lock(); }
    void unlock() UNLOCK_FUNCTION() { Parent::unlock(); }
    bool try_lock() EXCLUSIVE_TRYLOCK_FUNCTION(true) { return Parent::try_lock(); }

    using unique_lock = std::unique_lock<Parent>;
#ifdef __clang__
    /** For Clang's negative capabilities: EXCLUSIVE_LOCKS_REQUIRED(!mutex)
     *  says that the mutex must not be held. */
    const AnnotatedMixin& operator!() const { return *this; }
#endif
};

/** A mutex the thread that holds it may take again, as Bitcoin Core's
 *  cs_main is; new code takes Mutex. */
using RecursiveMutex = AnnotatedMixin<std::recursive_mutex>;

/** A mutex a thread holds once at a time, which a condition variable can
 *  wait on. */
using Mutex = AnnotatedMixin<std::mutex>;

#define AssertLockHeld(cs) ::flow::AssertLockHeldInternal(#cs, __FILE__, __LINE__, &(cs))

inline void AssertLockNotHeldInline(const char* name, const char* file, int line, Mutex* cs)
    EXCLUSIVE_LOCKS_REQUIRED(!cs)
{
    AssertLockNotHeldInternal(name, file, line, cs);
}
inline void AssertLockNotHeldInline(const char* name, const char* file, int line, RecursiveMutex* cs)
    LOCKS_EXCLUDED(cs)
{
    AssertLockNotHeldInternal(name, file, line, cs);
}
#define AssertLockNotHeld(cs) ::flow::AssertLockNotHeldInline(#cs, __FILE__, __LINE__, &(cs))

/**
 * A std::unique_lock on a mutex of this file, after Bitcoin Core's
 * UniqueLock, which records the lock for the checks of DEBUG_LOCKORDER.
 * LOCK and its kin make one.
 */
template <typename MutexType>
class SCOPED_LOCKABLE UniqueLock : public MutexType::unique_lock
{
private:
    using Base = typename MutexType::unique_lock;

    void Enter(const char* name, const char* file, int line)
    {
        EnterCritical(name, file, line, Base::mutex());
        Base::lock();
    }

    bool TryEnter(const char* name, const char* file, int line)
    {
        EnterCritical(name, file, line, Base::mutex(), /*try_lock=*/true);
        if (Base::try_lock()) return true;
        LeaveCritical();
        return false;
    }

public:
    UniqueLock(MutexType& mutex, const char* name, const char* file, int line, bool try_lock = false)
        EXCLUSIVE_LOCK_FUNCTION(mutex)
        : Base{mutex, std::defer_lock}
    {
        if (try_lock) {
            TryEnter(name, file, line);
        } else {
            Enter(name, file, line);
        }
    }

    ~UniqueLock() UNLOCK_FUNCTION()
    {
        if (Base::owns_lock()) LeaveCritical();
    }

    /** Whether the lock is held: false after a TRY_LOCK that failed. */
    explicit operator bool() const { return Base::owns_lock(); }

protected:
    // For reverse_lock, which keeps the mutex in one while it is let go.
    UniqueLock() = default;

public:
    /**
     * Let go of a lock for the scope of the reverse lock and take it again
     * at its end, after Bitcoin Core's reverse_lock. Under DEBUG_LOCKORDER
     * only the lock taken last may be let go. REVERSE_LOCK makes one.
     */
    class reverse_lock
    {
    public:
        explicit reverse_lock(UniqueLock& lock, const char* guard_name, const char* file, int line)
            : m_lock{lock}, m_file{file}, m_line{line}
        {
            CheckLastCritical(static_cast<void*>(m_lock.mutex()), m_lock_name, guard_name, file, line);
            m_lock.unlock();
            LeaveCritical();
            m_lock.swap(m_held);
        }

        ~reverse_lock()
        {
            m_held.swap(m_lock);
            EnterCritical(m_lock_name.c_str(), m_file.c_str(), m_line, m_lock.mutex());
            m_lock.lock();
        }

        reverse_lock(const reverse_lock&) = delete;
        reverse_lock& operator=(const reverse_lock&) = delete;

    private:
        UniqueLock& m_lock;
        /** The mutex, unlocked, while the reverse lock lasts. */
        UniqueLock m_held;
        std::string m_lock_name;
        const std::string m_file;
        const int m_line;
    };
    friend class reverse_lock;
};

#define REVERSE_LOCK(g, cs) \
    typename std::decay_t<decltype(g)>::reverse_lock UNIQUE_NAME(revlock)(g, #cs, __FILE__, __LINE__)

// Taking a Mutex requires it not held, so that Clang catches a thread taking
// it twice; a RecursiveMutex need only not be held in the enclosing scope.
inline Mutex& MaybeCheckNotHeld(Mutex& cs) EXCLUSIVE_LOCKS_REQUIRED(!cs) LOCK_RETURNED(cs) { return cs; }
template <typename MutexType>
inline MutexType& MaybeCheckNotHeld(MutexType& cs) LOCKS_EXCLUDED(cs) LOCK_RETURNED(cs)
{
    return cs;
}

} // namespace flow

/** Take cs for the rest of the scope. */
#define LOCK(cs) ::flow::UniqueLock UNIQUE_NAME(criticalblock)(::flow::MaybeCheckNotHeld(cs), #cs, __FILE__, __LINE__)
/** Take cs1, then cs2, for the rest of the scope. */
#define LOCK2(cs1, cs2)                                                                          \
    ::flow::UniqueLock criticalblock1(::flow::MaybeCheckNotHeld(cs1), #cs1, __FILE__, __LINE__); \
    ::flow::UniqueLock criticalblock2(::flow::MaybeCheckNotHeld(cs2), #cs2, __FILE__, __LINE__)
#define LOCK_ARGS(cs) ::flow::MaybeCheckNotHeld(cs), #cs, __FILE__, __LINE__
/** Try to take cs as the lock name, which says whether it was taken. */
#define TRY_LOCK(cs, name) ::flow::UniqueLock name(LOCK_ARGS(cs), true)
/** Take cs as the lock name, for a condition variable to wait with. */
#define WAIT_LOCK(cs, name) ::flow::UniqueLock name(LOCK_ARGS(cs))
/** Run code with cs held, and give what it returns. */
#define WITH_LOCK(cs, code) (::flow::MaybeCheckNotHeld(cs), [&]() -> decltype(auto) { LOCK(cs); code; }())

#endif // FLOWCOIN_SYNC_H
