#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit
"""Generate the bech32m address test vectors of FlowCoin.

Usage:
    gen_bech32m_vectors.py > src/test/data/bech32m_vectors.txt

The script implements bech32m from BIP 350 on its own, checks that
implementation against the BIP's test vectors, and only then writes the
addresses of FlowCoin's three human-readable parts. Every address is the
Bech32m encoding of a witness version and a program; the C++ tests decode
each one back to its program and encode it again to the same string.
"""

import sys

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
GENERATOR = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]

HRPS = ("flc", "tflc", "rflc")


def polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk


def hrp_expand(s):
    return [ord(x) >> 5 for x in s] + [0] + [ord(x) & 31 for x in s]


def convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32m_encode(hrp, data5):
    values = hrp_expand(hrp) + data5
    chk = polymod(values + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    checksum = [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data5 + checksum)


def bech32m_decode(s):
    """Return (hrp, data5 without the checksum), or None when invalid."""
    if any(c.islower() for c in s) and any(c.isupper() for c in s):
        return None
    # The BIP 173 reference lowercases a string of one case, so an upper-case
    # address decodes to the address of its lower-case form.
    s = s.lower()
    if "1" not in s:
        return None
    sep = s.rfind("1")
    hrp = s[:sep]
    if sep == 0 or not hrp or len(hrp) > 83:
        return None
    for c in hrp:
        if not 33 <= ord(c) <= 126:
            return None
    reverse = {c: i for i, c in enumerate(CHARSET)}
    reverse.update({c.upper(): i for i, c in enumerate(CHARSET)})
    data5 = []
    for c in s[sep + 1 :]:
        if c not in reverse:
            return None
        data5.append(reverse[c])
    if len(data5) < 6:
        return None
    if polymod(hrp_expand(hrp) + data5) != BECH32M_CONST:
        return None
    return hrp, data5[:-6]


def encode_address(hrp, version, program):
    return bech32m_encode(hrp, [version] + convertbits(program, 8, 5, True))


# The BIP 350 vectors the script checks itself against before it writes
# anything: strings that are valid Bech32m, and strings that are not, each
# for the reason the BIP gives.
VALID = [
    "A1LQFN3A",
    "a1lqfn3a",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
    "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
]
INVALID = [
    "qyrz8wqd2c9m",  # no separator
    "1qyrz8wqd2c9m",  # empty HRP
    "y1b0jsk6g",  # data character 'b' is outside the charset
    "in1muywd",  # too short a checksum
    "M1VUXWEZ",  # checksum of the upper-case form of the HRP
    " 1xj0phk",  # HRP character 0x20
    "\x7f1g6xzxy",  # HRP character 0x7F
    "\x801vctc34",  # HRP character 0x80
]


def self_check():
    for s in VALID:
        decoded = bech32m_decode(s)
        if decoded is None:
            sys.exit(f"self-check: {s!r} should be valid Bech32m")
        hrp, data5 = decoded
        if bech32m_encode(hrp, data5) != s.lower():
            sys.exit(f"self-check: {s!r} does not round-trip")
        print(f"  valid   {len(s):4d}  {s}", file=sys.stderr)
    for s in INVALID:
        if bech32m_decode(s) is not None:
            sys.exit(f"self-check: {s!r} should be invalid Bech32m")
    print("  self-check passed against the BIP 350 vectors", file=sys.stderr)


def prog(n, fill):
    return bytes(fill(i) & 0xFF for i in range(n))


# The programs the vectors cover: the genesis key, the smallest and the
# largest program at each end of the version range, and a version above the
# assigned range. Every human-readable part gets every one of them.
CASES = [
    (0, bytes(32)),  # v0, the genesis key of 32 zero bytes
    (0, prog(32, lambda i: i)),  # v0, 0x00..0x1f
    (0, prog(64, lambda i: i * 13 + 7)),  # v0, the largest program
    (1, prog(32, lambda i: i * 31 + 5)),  # v1, a script hash
    (1, bytes([0xAB, 0xCD])),  # v1, the smallest program
    (1, prog(64, lambda i: 255 - i)),  # v1, the largest program
    (2, prog(32, lambda i: i + 1)),  # v2
    (2, bytes([0x00, 0x01])),  # v2, the smallest program
    (2, prog(64, lambda i: i * 3 + 1)),  # v2, the largest program
    (16, prog(32, lambda i: i * 7 + 3)),  # v16, the highest version
    (16, prog(64, lambda i: i * 5 + 2)),  # v16, the largest: the longest address
]

HEADER = """\
# bech32m address test vectors of FlowCoin's three human-readable parts.
#
# Generated by contrib/testgen/gen_bech32m_vectors.py; do not edit. The
# script implements bech32m from BIP 350 and checks that implementation
# against the BIP's own test vectors before it writes these.
#
# One address per line, fields separated by spaces:
#   HRP VERSION PROGRAM_HEX ADDRESS_LENGTH ADDRESS
# HRP is flc for mainnet, tflc for testnet and rflc for regtest. VERSION is
# the witness version in decimal, PROGRAM_HEX is the program in hex, and
# ADDRESS_LENGTH is the length of ADDRESS in characters. An address is the
# Bech32m encoding of the version as one 5-bit value and the program
# regrouped from 8 to 5 bits, with the checksum. The tests decode each one
# back to its program and encode it again to the same string."""


def main():
    self_check()
    print(HEADER)
    for hrp in HRPS:
        for version, program in CASES:
            address = encode_address(hrp, version, program)
            print(f"{hrp} {version} {program.hex()} {len(address)} {address}")


if __name__ == "__main__":
    main()
