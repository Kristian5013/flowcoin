#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the transport tests.

The answers are from a model of the transport that shares nothing with the
code under test. It is put together from the transcriptions that write the
known answers of the parts: FIPS 203 in mlkem/vectors.py, SP 800-185 in
keccak/vectors.py and RFC 8439 in chachapoly/vectors.py, each of them
checked there against the vectors of its standard. What is new here is how
the transport joins the parts, written as plainly as it can be.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256

# The transcriptions are files of the tests of other modules. Importing them
# is not to leave their compiled form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from chachapoly import vectors as chachapoly  # noqa: E402
from keccak import vectors as keccak  # noqa: E402
from mlkem import vectors as mlkem  # noqa: E402

LABEL = b"FlowCoin transport v1"

# The purposes that a key has a nonce for.
SEALS = 0
SUCCEEDS = 1


def nonce(number, purpose):
    return number.to_bytes(8, "little") + purpose.to_bytes(4, "little")


class Direction:
    """The keys of one direction, from the first key that the key derivation
    gives it."""

    def __init__(self, first_key):
        self.key = first_key
        self.number = 0
        self.succeed()

    def succeed(self):
        """The key and the mask of packet `number`, from the key before."""
        block = chachapoly.chacha20_block(self.key, 0, nonce(self.number, SUCCEEDS))
        self.key = block[:32]
        self.mask = block[32:35]

    def seal(self, contents):
        length = len(contents).to_bytes(3, "little")
        masked = bytes(x ^ y for x, y in zip(length, self.mask))
        ciphertext, tag = chachapoly.aead_encrypt(masked, self.key, nonce(self.number, SEALS),
                                                  contents)
        self.number += 1
        self.succeed()
        return masked + ciphertext + tag


def derive(secret, network, initiation, response):
    """The first keys of the two directions, from the initiator and to it,
    and the session identifier."""
    derived = keccak.kmac256(secret, network + initiation + response, 96, LABEL)
    return derived[:32], derived[32:64], derived[64:]


def pattern(length, start=0):
    """Bytes of the pattern that the tests take their inputs from."""
    return bytes((167 * i + 13) & 0xff for i in range(start, start + length))


# The inputs of an exchange are bytes of the pattern: the seed of the
# initiator from its start, then the random bytes of the responder, then the
# name of the network.
SEED = pattern(64)
RANDOM = pattern(32, 64)
NETWORK_AT = 96

# The lengths that the name of the network has in the exchanges: none, a
# few bytes, and those around the 136 bytes of a block of the key
# derivation, which absorbs the name at the start of a block.
NETWORK_LENGTHS = [0, 1, 20, 135, 136, 137, 300]

# The contents of the packets that each side sends after the first
# exchange, by their lengths: packet i of the initiator holds the bytes of
# the pattern from byte i on, packet i of the responder those from byte
# RESPONDER_AT + i on.
LENGTHS = [0, 1, 13, 63, 64, 65, 447, 448, 449, 511, 512, 513, 1000, 1023, 1024, 1025, 4096,
           65535, 65536, 70000] + [37 * n % 300 for n in range(40)]
RESPONDER_AT = 1000


def exchange(network):
    """The two messages, and what the model derives from them."""
    initiation, dk = mlkem.keygen_internal(SEED[:32], SEED[32:])
    secret, response = mlkem.encaps_internal(initiation, RANDOM)
    assert mlkem.decaps_internal(dk, response) == secret
    return initiation, response, derive(secret, network, initiation, response)


def conversation(first_key, start):
    """One digest over the packets that a side sends."""
    direction = Direction(first_key)
    packets = shake_256()
    for i, length in enumerate(LENGTHS):
        packets.update(direction.seal(pattern(length, start + i)))
    return packets.digest(64)


# A direction far into a connection: its packet number fills the eight bytes
# of the nonce with different values. The key and the mask are bytes of the
# pattern, the contents of its two packets the bytes after them.
FAR = 0x0807060504030201
FAR_CONTENTS = 100


def far():
    """One digest over two packets of that direction."""
    direction = Direction(bytes(32))
    direction.key, direction.mask, direction.number = pattern(32), pattern(3, 32), FAR
    packets = shake_256()
    for i in range(2):
        packets.update(direction.seal(pattern(FAR_CONTENTS, 35 + i * FAR_CONTENTS)))
    return packets.digest(64)


def c_hex(data):
    text = data.hex()
    return "\n     ".join(f'"{text[i:i + 64]}"' for i in range(0, len(text), 64))


def main():
    print("// Copyright (c) 2026 Kristian Pilatovich")
    print("// Distributed under the MIT software license, see the accompanying")
    print("// file LICENSE or https://opensource.org/license/mit.")
    print()
    print("// Known answers for tests.c, written by vectors.py from a model of the")
    print("// transport over the transcriptions of FIPS 203, SP 800-185 and RFC 8439.")
    print("// Do not edit; run the script again.")
    print()
    print("#ifndef TEST_TRANSPORT_VECTORS_H")
    print("#define TEST_TRANSPORT_VECTORS_H")
    print()
    print("#include <stddef.h>")
    print("#include <stdint.h>")
    print()
    print("// The inputs are bytes of the test pattern: the seed of the initiator is its")
    print("// first 64, the random bytes of the responder are the 32 after them, and the")
    print("// name of the network starts at byte TRANSPORT_NETWORK_AT.")
    print("enum : size_t {")
    print(f"    TRANSPORT_NETWORK_AT = {NETWORK_AT},")
    print(f"    TRANSPORT_RESPONDER_AT = {RESPONDER_AT},")
    print("};")
    print()
    print("// An exchange with a name of the network of the given length. The two messages")
    print("// are given by their SHAKE256 of 64 bytes, in hex as the session identifier is.")
    print("struct transport_exchange {")
    print("    size_t network_len;")
    print("    const char *initiation;")
    print("    const char *response;")
    print("    const char *session;")
    print("};")
    print()
    print("static const struct transport_exchange transport_exchanges[] = {")
    first = None
    for network_len in NETWORK_LENGTHS:
        initiation, response, derived = exchange(pattern(network_len, NETWORK_AT))
        first = first or derived
        print(f"    {{{network_len},")
        print(f"     {c_hex(shake_256(initiation).digest(64))},")
        print(f"     {c_hex(shake_256(response).digest(64))},")
        print(f"     {c_hex(derived[2])}}},")
    print("};")
    print()
    print("// The lengths of the contents of the packets that each side sends after the")
    print("// first exchange above. Packet i of the initiator holds the bytes of the pattern")
    print("// from byte i on, and packet i of the responder those from byte")
    print("// TRANSPORT_RESPONDER_AT + i on.")
    print("static const size_t transport_lengths[] = {")
    for i in range(0, len(LENGTHS), 12):
        print("    " + ", ".join(str(length) for length in LENGTHS[i:i + 12]) + ",")
    print("};")
    print()
    print("// SHAKE256 with 64 bytes of output over the packets of each side, one after")
    print("// another.")
    print("static const char transport_from_initiator[] =")
    print(f"    {c_hex(conversation(first[0], 0)).replace('     ', '    ')};")
    print()
    print("static const char transport_from_responder[] =")
    print(f"    {c_hex(conversation(first[1], RESPONDER_AT)).replace('     ', '    ')};")
    print()
    print("// The session identifier of the initiator in the first exchange, had the first")
    print("// byte of the response reached it with its lowest bit changed.")
    initiation, dk = mlkem.keygen_internal(SEED[:32], SEED[32:])
    _, response = mlkem.encaps_internal(initiation, RANDOM)
    changed = bytes([response[0] ^ 1]) + response[1:]
    session = derive(mlkem.decaps_internal(dk, changed), b"", initiation, changed)[2]
    print("static const char transport_session_of_changed[] =")
    print(f"    {c_hex(session)};")
    print()
    print("// A direction at packet number TRANSPORT_FAR: its key is the first 32 bytes of")
    print("// the pattern and its mask the three after them. SHAKE256 with 64 bytes of")
    print("// output over its next two packets, whose contents are the bytes of the pattern")
    print("// that follow, TRANSPORT_FAR_CONTENTS for each.")
    print(f"enum : uint64_t {{ TRANSPORT_FAR = {FAR:#018x} }};")
    print(f"enum : size_t {{ TRANSPORT_FAR_CONTENTS = {FAR_CONTENTS} }};")
    print()
    print("static const char transport_far[] =")
    print(f"    {c_hex(far()).replace('     ', '    ')};")
    print()
    print("#endif")


if __name__ == "__main__":
    main()
