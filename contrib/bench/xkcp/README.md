# Comparison with XKCP

`run.sh` measures FlowCoin's Keccak back ends against
[XKCP](https://github.com/XKCP/XKCP), the Keccak team's own package, at a
pinned commit. Before it measures anything, it checks that every back end
gives the same permutation and SHAKE256 output as XKCP. Both sides are
timed by the same code, `src/bench/bench.h`.

It needs a FlowCoin build, git, make and xsltproc, which XKCP's build uses.

```sh
contrib/bench/xkcp/run.sh [BUILD_DIR] [WORK_DIR]
```

`BUILD_DIR` is a FlowCoin build directory, `build` by default. XKCP is
fetched and built in `WORK_DIR`, by default `BUILD_DIR/xkcp`.

| XKCP target                      | FlowCoin back end                              |
|----------------------------------|------------------------------------------------|
| `generic64lc`                    | `generic`: lane complementing, baseline x86-64 |
| `generic64` with `-march=native` | `bmi2`: ANDN and RORX on both sides            |
| `generic64`                      | plain C with baseline flags, for reference     |
| `AVX2`                           | `avx2`: one state, and four at once            |
| `AVX512`                         | `avx512`, on CPUs that have AVX-512            |

The results on the reference machine are in `doc/SPEC.md`, section 2.1.
