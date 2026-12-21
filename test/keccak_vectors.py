#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes keccak_vectors.h, the known answers of the Keccak tests.

The answers come from two sources that share nothing with the code under
test: Python's hashlib for the four functions, and for the bare permutation
a transcription of FIPS 202 that derives the rotation offsets and round
constants from their definitions instead of tabulating them. The
transcription is itself checked against hashlib before it is used.

Usage: keccak_vectors.py > keccak_vectors.h
"""

import hashlib

MASK = (1 << 64) - 1


def rol(lane, n):
    n %= 64
    return ((lane << n) | (lane >> (64 - n))) & MASK


def rho_offsets():
    """FIPS 202, algorithm 2."""
    offsets = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        offsets[x][y] = (t + 1) * (t + 2) // 2
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


def rc_bit(t):
    """FIPS 202, algorithm 5."""
    if t % 255 == 0:
        return 1
    r = [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(t % 255):
        r = [0] + r
        r[0] ^= r[8]
        r[4] ^= r[8]
        r[5] ^= r[8]
        r[6] ^= r[8]
        r = r[:8]
    return r[0]


def round_constant(index):
    """FIPS 202, algorithm 6."""
    return sum(rc_bit(j + 7 * index) << (2**j - 1) for j in range(7))


RHO = rho_offsets()


def keccak_f1600(state):
    """The permutation of 25 lanes; lane (x, y) is state[x + 5 * y]."""
    a = [[state[x + 5 * y] for y in range(5)] for x in range(5)]
    for index in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], RHO[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & MASK & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= round_constant(index)
    return [a[i % 5][i // 5] for i in range(25)]


def sponge(rate, suffix, message, out_len):
    """A sponge over keccak_f1600, to check the permutation against hashlib."""
    block = bytearray(message) + bytes([suffix]) + bytes(-(len(message) + 1) % rate)
    block[-1] |= 0x80
    state = [0] * 25
    for start in range(0, len(block), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[start + 8 * i:start + 8 * i + 8], "little")
        state = keccak_f1600(state)
    out = b""
    while len(out) < out_len:
        out += b"".join(lane.to_bytes(8, "little") for lane in state[:rate // 8])
        state = keccak_f1600(state)
    return out[:out_len]


def pattern(length):
    """The message every test hashes a prefix of."""
    return bytes((167 * i + 13) & 0xff for i in range(length))


FUNCTIONS = {
    "shake128": (168, lambda m, n: hashlib.shake_128(m).digest(n)),
    "shake256": (136, lambda m, n: hashlib.shake_256(m).digest(n)),
    "sha3_256": (136, lambda m, n: hashlib.sha3_256(m).digest()),
    "sha3_512": (72, lambda m, n: hashlib.sha3_512(m).digest()),
}

DIGEST_LEN = {"sha3_256": 32, "sha3_512": 64}


def sweep_out_len(name, rate, message_len):
    """Output lengths that cross every block boundary as the message grows."""
    return DIGEST_LEN.get(name, message_len % (2 * rate + 5))


def sweep(name):
    """One digest over the outputs for every message length up to three blocks."""
    rate, function = FUNCTIONS[name]
    outputs = hashlib.shake_256()
    for message_len in range(3 * rate + 2):
        outputs.update(function(pattern(message_len), sweep_out_len(name, rate, message_len)))
    return outputs.digest(64)


def c_lanes(name, lanes):
    rows = [", ".join(f"0x{lane:016x}" for lane in lanes[i:i + 3]) for i in range(0, 25, 3)]
    body = ",\n    ".join(rows)
    return f"static const uint64_t {name}[25] = {{\n    {body},\n}};\n"


def c_string(name, data):
    text = data.hex()
    lines = [text[i:i + 80] for i in range(0, len(text), 80)] or [""]
    body = "\n    ".join(f'"{line}"' for line in lines)
    return f"static const char {name}[] =\n    {body};\n"


def main():
    for rate, suffix, reference in ((136, 0x1f, hashlib.shake_256), (168, 0x1f, hashlib.shake_128)):
        for length in (0, 1, rate - 1, rate, rate + 1, 500):
            expected = reference(pattern(length)).digest(400)
            assert sponge(rate, suffix, pattern(length), 400) == expected

    print("// Copyright (c) 2026 Kristian Pilatovich")
    print("// Distributed under the MIT software license, see the accompanying")
    print("// file LICENSE or https://opensource.org/license/mit.")
    print()
    print("// Known answers for keccak_tests.c, written by keccak_vectors.py from Python's")
    print("// hashlib and a transcription of FIPS 202. Do not edit; run the script again.")
    print()
    print("#ifndef TEST_KECCAK_VECTORS_H")
    print("#define TEST_KECCAK_VECTORS_H")
    print()
    print("#include <stddef.h>")
    print("#include <stdint.h>")
    print()
    print("// Keccak-f[1600] applied once and twice to the all-zero state.")
    once = keccak_f1600([0] * 25)
    print(c_lanes("keccak_f1600_once", once))
    print(c_lanes("keccak_f1600_twice", keccak_f1600(once)))
    print("// A function applied to the first message_len bytes of the test pattern, in hex.")
    print("struct keccak_vector {")
    print("    size_t message_len;")
    print("    const char *output;")
    print("};")
    print()
    for name, (rate, function) in FUNCTIONS.items():
        print(f"static const struct keccak_vector {name}_vectors[] = {{")
        lengths = [0, 1, rate - 1, rate, rate + 1, 2 * rate, 3 * rate + 5]
        for message_len in lengths:
            out_len = DIGEST_LEN.get(name, 32)
            text = function(pattern(message_len), out_len).hex()
            start = f"    {{{message_len}, "
            lines = [f'"{text[i:i + 80]}"' for i in range(0, len(text), 80)]
            print(start + ("\n" + " " * len(start)).join(lines) + "},")
        print("};")
        print()
    print("// The examples NIST publishes with FIPS 202: the byte a3, 200 times.")
    a3 = bytes([0xa3]) * 200
    for name, (rate, function) in FUNCTIONS.items():
        print(c_string(f"{name}_of_a3", function(a3, DIGEST_LEN.get(name, 512))))
    print("// SHAKE256 with 64 bytes of output over the outputs of a function for every")
    print("// message length from 0 to three blocks and a byte. A SHAKE output for message")
    print("// length n is n % (2 * rate + 5) bytes long.")
    for name in FUNCTIONS:
        print(c_string(f"{name}_sweep", sweep(name)))
    print("#endif")


if __name__ == "__main__":
    main()
