// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit

#include <randomenv.h>

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>
#include <type_traits>

#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/auxv.h>
#endif
#if defined(__x86_64__)
#include <cpuid.h>
#endif

extern char** environ;

namespace flow {
namespace {

template <typename T>
void Add(crypto::CSHAKE& hasher, const T& value) noexcept
{
    static_assert(std::is_trivially_copyable_v<T>);
    hasher.Write({reinterpret_cast<const uint8_t*>(&value), sizeof(value)});
}

/** A string with its terminating zero, so that consecutive strings stay apart. */
void AddString(crypto::CSHAKE& hasher, const char* s) noexcept
{
    if (s != nullptr) hasher.Write({reinterpret_cast<const uint8_t*>(s), std::strlen(s) + 1});
}

/** A file's metadata and its first megabyte. */
void AddFile(crypto::CSHAKE& hasher, const char* path) noexcept
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd == -1) return;
    Add(hasher, fd);
    struct stat sb{};
    if (fstat(fd, &sb) == 0) Add(hasher, sb);
    uint8_t buffer[4096];
    size_t total = 0;
    ssize_t n;
    // Files in /proc come a piece at a time, so read until the end.
    while (total < (size_t{1} << 20) && (n = read(fd, buffer, sizeof(buffer))) > 0) {
        hasher.Write({buffer, static_cast<size_t>(n)});
        total += static_cast<size_t>(n);
    }
    close(fd);
}

/** A path's metadata. */
void AddPath(crypto::CSHAKE& hasher, const char* path) noexcept
{
    struct stat sb{};
    if (stat(path, &sb) == 0) {
        AddString(hasher, path);
        Add(hasher, sb);
    }
}

void AddSockaddr(crypto::CSHAKE& hasher, const sockaddr* addr) noexcept
{
    if (addr == nullptr) return;
    switch (addr->sa_family) {
    case AF_INET:
        hasher.Write({reinterpret_cast<const uint8_t*>(addr), sizeof(sockaddr_in)});
        break;
    case AF_INET6:
        hasher.Write({reinterpret_cast<const uint8_t*>(addr), sizeof(sockaddr_in6)});
        break;
    default:
        Add(hasher, addr->sa_family);
    }
}

#if defined(__x86_64__)

void AddCpuid(crypto::CSHAKE& hasher, uint32_t leaf, uint32_t subleaf, uint32_t& a, uint32_t& b, uint32_t& c,
              uint32_t& d) noexcept
{
    __cpuid_count(leaf, subleaf, a, b, c, d);
    for (const uint32_t value : {leaf, subleaf, a, b, c, d}) Add(hasher, value);
}

/** Every standard and extended CPUID leaf, with the subleaves of leaves 4, 7, 11 and 13. */
void AddAllCpuid(crypto::CSHAKE& hasher) noexcept
{
    uint32_t a, b, c, d;
    AddCpuid(hasher, 0, 0, a, b, c, d); // a is the highest standard leaf
    const uint32_t max = a;
    for (uint32_t leaf = 1; leaf <= max && leaf <= 0xFF; ++leaf) {
        uint32_t max_subleaf = 0;
        for (uint32_t subleaf = 0; subleaf <= 0xFF; ++subleaf) {
            AddCpuid(hasher, leaf, subleaf, a, b, c, d);
            if (leaf == 4) {
                if ((a & 0x1f) == 0) break;
            } else if (leaf == 7) {
                if (subleaf == 0) max_subleaf = a;
                if (subleaf == max_subleaf) break;
            } else if (leaf == 11) {
                if ((c & 0xff00) == 0) break;
            } else if (leaf == 13) {
                if (a == 0 && b == 0 && c == 0 && d == 0) break;
            } else {
                break; // other leaves: subleaf 0 only
            }
        }
    }
    AddCpuid(hasher, 0x80000000, 0, a, b, c, d); // a is the highest extended leaf
    const uint32_t ext_max = a;
    for (uint32_t leaf = 0x80000001; leaf <= ext_max && leaf <= 0x800000FF; ++leaf) {
        AddCpuid(hasher, leaf, 0, a, b, c, d);
    }
}

#endif

} // namespace

void RandAddDynamicEnv(crypto::CSHAKE& hasher) noexcept
{
    // Clocks.
    timespec ts{};
#ifdef CLOCK_MONOTONIC
    clock_gettime(CLOCK_MONOTONIC, &ts);
    Add(hasher, ts);
#endif
#ifdef CLOCK_REALTIME
    clock_gettime(CLOCK_REALTIME, &ts);
    Add(hasher, ts);
#endif
#ifdef CLOCK_BOOTTIME
    clock_gettime(CLOCK_BOOTTIME, &ts);
    Add(hasher, ts);
#endif
    timeval tv{};
    gettimeofday(&tv, nullptr);
    Add(hasher, tv);
    Add(hasher, std::chrono::system_clock::now().time_since_epoch().count());
    Add(hasher, std::chrono::steady_clock::now().time_since_epoch().count());
    Add(hasher, std::chrono::high_resolution_clock::now().time_since_epoch().count());

    // Resource usage of this process.
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) == 0) Add(hasher, usage);

#if defined(__linux__)
    // Kernel statistics.
    for (const char* path : {"/proc/diskstats", "/proc/vmstat", "/proc/schedstat", "/proc/zoneinfo", "/proc/meminfo",
                             "/proc/softirqs", "/proc/stat", "/proc/self/schedstat", "/proc/self/status"}) {
        AddFile(hasher, path);
    }
#endif

    // Stack and heap addresses.
    void* addr = std::malloc(4097);
    Add(hasher, &addr);
    Add(hasher, addr);
    std::free(addr);
}

void RandAddStaticEnv(crypto::CSHAKE& hasher) noexcept
{
    // Properties of the compiler and the platform.
    Add(hasher, CHAR_MIN < 0);
    Add(hasher, sizeof(void*));
    Add(hasher, sizeof(long));
    Add(hasher, sizeof(int));
#if defined(__GNUC__)
    Add(hasher, __GNUC__);
    Add(hasher, __GNUC_MINOR__);
    Add(hasher, __GNUC_PATCHLEVEL__);
#endif
    Add(hasher, __cplusplus);
#ifdef _XOPEN_VERSION
    Add(hasher, _XOPEN_VERSION);
#endif
#ifdef __VERSION__
    AddString(hasher, __VERSION__);
#endif

#if defined(__linux__)
    // What the kernel tells the process at exec, among it 16 random bytes.
    Add(hasher, getauxval(AT_HWCAP));
    Add(hasher, getauxval(AT_HWCAP2));
    if (const auto* random_bytes = reinterpret_cast<const uint8_t*>(getauxval(AT_RANDOM))) {
        hasher.Write({random_bytes, 16});
    }
    AddString(hasher, reinterpret_cast<const char*>(getauxval(AT_PLATFORM)));
    AddString(hasher, reinterpret_cast<const char*>(getauxval(AT_EXECFN)));
#endif

#if defined(__x86_64__)
    AddAllCpuid(hasher);
#endif

    // Addresses that vary with address space layout randomization: the
    // stack, this library, the C library's data, the thread's errno.
    Add(hasher, &hasher);
    Add(hasher, &RandAddStaticEnv);
    Add(hasher, stdout);
    Add(hasher, &errno);
    Add(hasher, environ);

    // Host name and network interfaces.
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        hasher.Write({reinterpret_cast<const uint8_t*>(hostname), strnlen(hostname, sizeof(hostname))});
    }
    ifaddrs* interfaces = nullptr;
    if (getifaddrs(&interfaces) == 0) {
        for (const ifaddrs* it = interfaces; it != nullptr; it = it->ifa_next) {
            Add(hasher, it);
            AddString(hasher, it->ifa_name);
            Add(hasher, it->ifa_flags);
            AddSockaddr(hasher, it->ifa_addr);
            AddSockaddr(hasher, it->ifa_netmask);
            AddSockaddr(hasher, it->ifa_dstaddr);
        }
        freeifaddrs(interfaces);
    }

    // The kernel, the file system and system files.
    utsname name{};
    if (uname(&name) != -1) {
        for (const char* field : {name.sysname, name.nodename, name.release, name.version, name.machine}) {
            AddString(hasher, field);
        }
    }
    for (const char* path : {"/", ".", "/tmp", "/home", "/proc"}) AddPath(hasher, path);
#if defined(__linux__)
    for (const char* path : {"/proc/cmdline", "/proc/cpuinfo", "/proc/version"}) AddFile(hasher, path);
#endif
    for (const char* path : {"/etc/passwd", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/timezone",
                             "/etc/localtime"}) {
        AddFile(hasher, path);
    }

    // Environment variables.
    if (environ != nullptr) {
        for (char** var = environ; *var != nullptr; ++var) AddString(hasher, *var);
    }

    // Process, session, user and group IDs, and the thread.
    Add(hasher, getpid());
    Add(hasher, getppid());
    Add(hasher, getsid(0));
    Add(hasher, getpgid(0));
    Add(hasher, getuid());
    Add(hasher, geteuid());
    Add(hasher, getgid());
    Add(hasher, getegid());
    Add(hasher, std::hash<std::thread::id>{}(std::this_thread::get_id()));
}

} // namespace flow
