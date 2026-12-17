// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <sync.h>

#ifdef DEBUG_LOCKORDER

#include <cstdio>
#include <cstdlib>
#include <format>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace flow {

bool g_debug_lockorder_abort{true};

namespace {

// Early deadlock detection, as in Bitcoin Core. Thread 1 takes A, then B;
// thread 2 takes B, then A: the two may deadlock, depending on when they run.
// Each pair of locks a thread holds at once is kept in the order it took
// them, and a thread that takes a pair the other way round is stopped, even
// if no deadlock happens this time.

/** Where a lock was taken. */
class LockLocation
{
public:
    LockLocation(const char* name, const char* file, int line, bool try_lock)
        : m_name{name}, m_file{file}, m_line{line}, m_try{try_lock}, m_thread{std::this_thread::get_id()}
    {
    }

    std::string ToString() const
    {
        return std::format("'{}' in {}:{}{} (in thread {})", m_name, m_file, m_line, m_try ? " (TRY)" : "", m_thread);
    }

    const std::string& Name() const { return m_name; }

private:
    std::string m_name;
    std::string m_file;
    int m_line;
    bool m_try;
    std::thread::id m_thread;
};

using LockStackItem = std::pair<void*, LockLocation>;
using LockStack = std::vector<LockStackItem>;
using LockPair = std::pair<void*, void*>;

struct LockData {
    /** The locks each thread holds, in the order it took them. */
    std::unordered_map<std::thread::id, LockStack> lock_stacks;
    /** Each pair of locks a thread held at once, in the order it took them,
     *  with its lock stack when it first did. */
    std::map<LockPair, LockStack> lock_orders;
    /** The same pairs the other way round, to find a mutex's pairs. */
    std::set<LockPair> inverse_lock_orders;
    std::mutex mutex;
};

LockData& GetLockData()
{
    // Never destroyed, so that a mutex that goes while static objects are
    // destroyed still finds it.
    static LockData& lock_data = *new LockData;
    return lock_data;
}

/** Abort with details, or, while g_debug_lockorder_abort is false, throw
 *  std::logic_error with message. */
[[noreturn]] void Fail(const std::string& details, const std::string& summary, const std::string& message)
{
    if (g_debug_lockorder_abort) {
        std::fprintf(stderr, "%sAssertion failed: %s\n", details.c_str(), summary.c_str());
        std::abort();
    }
    throw std::logic_error{message};
}

[[noreturn]] void PotentialDeadlockDetected(const LockPair& mismatch, const LockStack& previous,
                                            const LockStack& current)
{
    std::string details = "POTENTIAL DEADLOCK DETECTED\nPrevious lock order was:\n";
    for (const auto& [mutex, location] : previous) {
        const char* mark = mutex == mismatch.first ? " (1)" : mutex == mismatch.second ? " (2)" : "";
        details += std::format("{} {}\n", mark, location.ToString());
    }
    details += "Current lock order is:\n";
    std::string name_a, name_b;
    for (const auto& [mutex, location] : current) {
        const char* mark = "";
        if (mutex == mismatch.first) {
            mark = " (1)";
            name_a = location.Name();
        }
        if (mutex == mismatch.second) {
            mark = " (2)";
            name_b = location.Name();
        }
        details += std::format("{} {}\n", mark, location.ToString());
    }
    Fail(details, "detected inconsistent lock order for " + current.back().second.ToString(),
         std::format("potential deadlock detected: {} -> {} -> {}", name_b, name_a, name_b));
}

[[noreturn]] void DoubleLockDetected(const void* mutex, const LockStack& stack)
{
    std::string details = "DOUBLE LOCK DETECTED\nLock order:\n";
    for (const auto& [held, location] : stack) {
        details += std::format("{} {}\n", held == mutex ? " (*)" : "", location.ToString());
    }
    Fail(details, "detected double lock for " + stack.back().second.ToString(), "double lock detected");
}

template <typename MutexType>
void PushLock(MutexType* cs, const LockLocation& location)
{
    constexpr bool recursive = std::is_base_of_v<std::recursive_mutex, MutexType>;

    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    LockStack& stack = data.lock_stacks[std::this_thread::get_id()];
    stack.emplace_back(cs, location);
    for (size_t i = 0; i + 1 < stack.size(); ++i) {
        void* const held = stack[i].first;
        if (held == cs) {
            if (recursive) break;
            // A Mutex taken twice by one thread is undefined behaviour; it is
            // stopped before it is taken.
            const LockStack copy = stack;
            stack.pop_back();
            DoubleLockDetected(cs, copy);
        }
        const LockPair pair{held, cs};
        if (data.lock_orders.contains(pair)) continue;
        const LockPair reversed{cs, held};
        if (const auto it = data.lock_orders.find(reversed); it != data.lock_orders.end()) {
            const LockStack copy = stack;
            stack.pop_back();
            PotentialDeadlockDetected(pair, it->second, copy);
        }
        data.lock_orders.emplace(pair, stack);
        data.inverse_lock_orders.insert(reversed);
    }
}

void PopLock()
{
    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    LockStack& stack = data.lock_stacks[std::this_thread::get_id()];
    stack.pop_back();
    if (stack.empty()) data.lock_stacks.erase(std::this_thread::get_id());
}

/** The locks the current thread holds; data.mutex must be held. */
const LockStack& CurrentStack(const LockData& data)
{
    static const LockStack none;
    const auto it = data.lock_stacks.find(std::this_thread::get_id());
    return it == data.lock_stacks.end() ? none : it->second;
}

/** The locks the current thread holds, a line each. */
std::string LocksHeld()
{
    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    std::string result;
    for (const auto& [mutex, location] : CurrentStack(data)) result += location.ToString() + "\n";
    return result;
}

bool LockHeld(void* cs)
{
    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    for (const auto& [mutex, location] : CurrentStack(data)) {
        if (mutex == cs) return true;
    }
    return false;
}

} // namespace

template <typename MutexType>
void EnterCritical(const char* name, const char* file, int line, MutexType* cs, bool try_lock)
{
    PushLock(cs, LockLocation{name, file, line, try_lock});
}
template void EnterCritical(const char*, const char*, int, std::mutex*, bool);
template void EnterCritical(const char*, const char*, int, std::recursive_mutex*, bool);

void LeaveCritical() { PopLock(); }

void CheckLastCritical(void* cs, std::string& lock_name, const char* guard_name, const char* file, int line)
{
    std::string details = "INCONSISTENT LOCK ORDER DETECTED\nCurrent lock order (least recent first) is:\n";
    {
        LockData& data = GetLockData();
        const std::lock_guard<std::mutex> guard{data.mutex};
        const LockStack& stack = CurrentStack(data);
        if (!stack.empty() && stack.back().first == cs) {
            lock_name = stack.back().second.Name();
            return;
        }
        for (const auto& [mutex, location] : stack) details += " " + location.ToString() + "\n";
    }
    Fail(details, std::format("{}:{} {} was not most recent critical section locked", file, line, guard_name),
         std::format("{} was not most recent critical section locked", guard_name));
}

template <typename MutexType>
void AssertLockHeldInternal(const char* name, const char* file, int line, MutexType* cs)
{
    if (LockHeld(cs)) return;
    std::fprintf(stderr, "Assertion failed: lock %s not held in %s:%i; locks held:\n%s", name, file, line,
                 LocksHeld().c_str());
    std::abort();
}
template void AssertLockHeldInternal(const char*, const char*, int, Mutex*);
template void AssertLockHeldInternal(const char*, const char*, int, RecursiveMutex*);

template <typename MutexType>
void AssertLockNotHeldInternal(const char* name, const char* file, int line, MutexType* cs)
{
    if (!LockHeld(cs)) return;
    std::fprintf(stderr, "Assertion failed: lock %s held in %s:%i; locks held:\n%s", name, file, line,
                 LocksHeld().c_str());
    std::abort();
}
template void AssertLockNotHeldInternal(const char*, const char*, int, Mutex*);
template void AssertLockNotHeldInternal(const char*, const char*, int, RecursiveMutex*);

void DeleteLock(void* cs)
{
    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    const LockPair first{cs, nullptr};
    for (auto it = data.lock_orders.lower_bound(first); it != data.lock_orders.end() && it->first.first == cs;) {
        data.inverse_lock_orders.erase(LockPair{it->first.second, it->first.first});
        it = data.lock_orders.erase(it);
    }
    for (auto it = data.inverse_lock_orders.lower_bound(first);
         it != data.inverse_lock_orders.end() && it->first == cs;) {
        data.lock_orders.erase(LockPair{it->second, it->first});
        it = data.inverse_lock_orders.erase(it);
    }
}

bool LockStackEmpty()
{
    LockData& data = GetLockData();
    const std::lock_guard<std::mutex> guard{data.mutex};
    return CurrentStack(data).empty();
}

} // namespace flow

#endif // DEBUG_LOCKORDER
