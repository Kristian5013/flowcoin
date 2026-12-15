#!/usr/bin/env bash
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit
#
# Benchmark FlowCoin's Keccak against XKCP, the Keccak team's reference package.
#
# Usage: contrib/bench/xkcp/run.sh [FLOWCOIN_BUILD_DIR] [WORK_DIR]
#   FLOWCOIN_BUILD_DIR  CMake build directory of FlowCoin (default: build)
#   WORK_DIR            where XKCP is fetched and built (default: FLOWCOIN_BUILD_DIR/xkcp)
#
# Compared pairs:
#   generic64lc               vs FlowCoin "generic" (lane complementing, baseline x86-64)
#   generic64 -march=native   vs FlowCoin "bmi2"    (ANDN/RORX available to both)
#   generic64                 plain C, baseline flags
#   AVX2                      vs FlowCoin "avx2"    (single-state asm + 4-way)
# AVX512 is built only when the CPU supports AVX-512.

set -euo pipefail

XKCP_URL="https://github.com/XKCP/XKCP.git"
XKCP_COMMIT="79847d2922fff4470ca640dfa9de4fd9ea8be43a"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BUILD="$(cd "${1:-$ROOT/build}" && pwd)"
WORK="${2:-$BUILD/xkcp}"
SRC_TREE="$WORK/src"
NATIVE_TREE="$WORK/native"

for lib in libflowcoin_crypto.a libflowcoin_bench_util.a; do
  if [[ ! -f "$BUILD/lib/$lib" ]]; then
    echo "error: $BUILD/lib/$lib not found; build FlowCoin first (cmake --build \"$BUILD\")" >&2
    exit 1
  fi
done

if [[ ! -d "$SRC_TREE/.git" ]]; then
  echo "Fetching XKCP $XKCP_COMMIT ..."
  mkdir -p "$SRC_TREE"
  git -C "$SRC_TREE" init --quiet
  git -C "$SRC_TREE" remote add origin "$XKCP_URL"
  git -C "$SRC_TREE" fetch --quiet --depth 1 origin "$XKCP_COMMIT"
  git -C "$SRC_TREE" checkout --quiet FETCH_HEAD
  git -C "$SRC_TREE" submodule update --quiet --init --depth 1
fi
if [[ ! -d "$NATIVE_TREE" ]]; then
  cp -r "$SRC_TREE" "$NATIVE_TREE"
fi

flavors=(generic64lc generic64 AVX2)
if grep -qw avx512f /proc/cpuinfo 2>/dev/null; then flavors+=(AVX512); fi

echo "Building XKCP: ${flavors[*]} and generic64 with -march=native ..."
for flavor in "${flavors[@]}"; do
  make -s -C "$SRC_TREE" "$flavor/libXKCP.a" > /dev/null
done
make -s -C "$NATIVE_TREE" generic64/libXKCP.a EXTRA_CFLAGS="-march=native" > /dev/null

run_compare() {
  local label="$1" tree="$2" flavor="$3"
  shift 3
  local bin="$WORK/xkcp_compare_${label}"
  g++ -std=c++23 -O2 "$@" \
      -I"$ROOT/src" -I"$tree/bin/$flavor/libXKCP.a.headers" \
      -DXKCP_FLAVOR="\"$label\"" \
      "$ROOT/contrib/bench/xkcp/xkcp_compare.cpp" \
      "$BUILD/lib/libflowcoin_bench_util.a" "$BUILD/lib/libflowcoin_crypto.a" \
      "$tree/bin/$flavor/libXKCP.a" -o "$bin"
  "$bin"
}

run_compare generic64lc "$SRC_TREE" generic64lc
run_compare generic64 "$SRC_TREE" generic64
run_compare generic64-native "$NATIVE_TREE" generic64
run_compare AVX2 "$SRC_TREE" AVX2 -DXKCP_HAS_TIMES4
if [[ " ${flavors[*]} " == *" AVX512 "* ]]; then
  run_compare AVX512 "$SRC_TREE" AVX512 -DXKCP_HAS_TIMES4 -DXKCP_HAS_TIMES8
fi
