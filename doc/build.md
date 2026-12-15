# Building FlowCoin

## Dependencies

FlowCoin needs a C++23 compiler, CMake 3.25 or later and Ninja. It is built
and tested with GCC 16 on Fedora 45. The build files also support Clang, but
no Clang build is tested yet.

```sh
sudo dnf install gcc-c++ cmake ninja-build
```

The sanitizer build needs the compiler's sanitizer runtimes, and the
constant-time check needs valgrind and its headers:

```sh
sudo dnf install libasan libubsan valgrind valgrind-devel
```

FlowCoin has no other dependencies: the cryptography is part of the source
tree.

## Presets

| Preset          | Directory           | Builds                                                    |
|-----------------|---------------------|-----------------------------------------------------------|
| `release`       | `build/`            | optimized code, the tests and the benchmarks              |
| `dev`           | `build-dev/`        | the same, with warnings as errors, as CI builds it        |
| `sanitizers`    | `build-sanitizers/` | AddressSanitizer and UBSan with debug info, no benchmarks |
| `constant-time` | `build-ct/`         | optimized code, the constant-time tests under valgrind    |

A workflow preset configures, builds and tests in one step:

```sh
cmake --workflow --preset dev
```

The steps can also run one at a time:

```sh
cmake --preset dev
cmake --build --preset dev
ctest --preset dev
```

Each build directory has a `compile_commands.json` for editors and other
tools.

## Options

| Option                 | Default | Effect                                                       |
|------------------------|---------|--------------------------------------------------------------|
| `FLOWCOIN_BUILD_TESTS` | `ON`    | build `test_flowcoin`                                        |
| `FLOWCOIN_BUILD_BENCH` | `ON`    | build `bench_flowcoin`                                       |
| `FLOWCOIN_WERROR`      | `OFF`   | treat compiler warnings as errors                            |
| `FLOWCOIN_SANITIZERS`  | empty   | sanitizers as for `-fsanitize=`, such as `address,undefined` |
| `FLOWCOIN_CT_VALGRIND` | `OFF`   | run the constant-time tests under valgrind                   |

Every build type keeps its assertions: the build removes `NDEBUG`, which
CMake's optimized build types define, as Bitcoin Core's build does.

## Tests

`ctest` runs each test suite as a test of its own, in parallel. The test
binary also runs on its own:

```sh
build/bin/test_flowcoin                              # every test
build/bin/test_flowcoin --run_test=block             # the block suite
build/bin/test_flowcoin --run_test=block/size_limit  # one test
build/bin/test_flowcoin --list                       # the names of the tests
build/bin/test_flowcoin sha3                         # tests whose names contain "sha3"
```

The test vectors are compiled into the binary, so it reads no files.
[contrib/testgen](../contrib/testgen) describes where each one comes from.

## Sanitizers

```sh
cmake --workflow --preset sanitizers
```

Without libubsan, undefined behaviour stops the program with a trap
instead of a report; the configure step says so.

## Constant-time check

The code that handles secrets marks them for valgrind, which then reports
any branch or memory access that depends on them. The check runs on an
optimized build, since that is the code that ships:

```sh
cmake --workflow --preset constant-time
```

## Benchmarks

```sh
build/bin/bench_flowcoin [--cpu=N] [--filter=TEXT]
```

The benchmarks pin themselves to one CPU, by default the first performance
core of a hybrid Intel CPU, and count core cycles through perf_event where
the kernel allows it. `--filter` runs only the benchmarks whose names
contain the text.

[contrib/bench/xkcp](../contrib/bench/xkcp) compares the Keccak back ends
with XKCP.
