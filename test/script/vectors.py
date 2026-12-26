#!/usr/bin/env python3
# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""Writes vectors.h, the known answers of the tests of the script language.

The answers are from a model that shares nothing with the code under test:
it follows the words of script.h, an operation at a time, on lists of byte
strings and on Python's whole numbers, and takes SHAKE256 from Python's
hashlib and cSHAKE256 from the transcription of SP 800-185 in the
generator of Keccak's answers.

A case that is written by hand names the answer that it is there for, and
the model is checked against that answer before anything is written. The
cases that are drawn have the answer of the model alone.

Usage: vectors.py > vectors.h
"""

import os
import sys
from hashlib import shake_256

# The model of the module below. Importing it is not to leave its compiled
# form in the tree.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from keccak import vectors as keccak  # noqa: E402

PROGRAM_MAX = 4096
ITEM_MAX = 128
DIRECT_MAX = 75
STACK_MAX = 64
NESTED_MAX = 16
NUMBER_MAX = 8
KEY_BYTES = 169
DIGEST_BYTES = 64
DIGEST_EVERY = 64

# The operations, by the numbers that Bitcoin's Script has for them.
PUSHDATA1, NEGATE1 = 0x4c, 0x4f
NOP, IF, NOTIF, ELSE, ENDIF, VERIFY, RETURN = 0x61, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6a
(TOALTSTACK, FROMALTSTACK, DROP2, DUP2, DUP3, OVER2, ROT2, SWAP2, IFDUP, DEPTH, DROP, DUP, NIP,
 OVER, PICK, ROLL, ROT, SWAP, TUCK, CAT) = range(0x6b, 0x7f)
SIZE, EQUAL, EQUALVERIFY = 0x82, 0x87, 0x88
ADD1, SUB1, NEGATE, ABS, NOT, NOTEQUAL0, ADD, SUB = 0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94
(BOOLAND, BOOLOR, NUMEQUAL, NUMEQUALVERIFY, NUMNOTEQUAL, LESSTHAN, GREATERTHAN, LESSTHANOREQUAL,
 GREATERTHANOREQUAL, MIN, MAX, WITHIN) = range(0x9a, 0xa6)
SHAKE256 = 0xc0
CHECKSIG, CHECKSIGVERIFY, CHECKMULTISIG, CHECKMULTISIGVERIFY = 0xac, 0xad, 0xae, 0xaf
CHECKHEIGHTVERIFY, CHECKAGEVERIFY = 0xb1, 0xb2

# The operations that are neither an item nor one of the four that decide
# what runs.
STEPS = ([NOP, VERIFY, RETURN] + list(range(TOALTSTACK, CAT + 1)) + [SIZE, EQUAL, EQUALVERIFY] +
         [ADD1, SUB1, NEGATE, ABS, NOT, NOTEQUAL0, ADD, SUB] + list(range(BOOLAND, WITHIN + 1)) +
         [SHAKE256, CHECKSIG, CHECKSIGVERIFY, CHECKMULTISIG, CHECKMULTISIGVERIFY,
          CHECKHEIGHTVERIFY, CHECKAGEVERIFY])


class Refused(Exception):
    """An operation that script.h refuses."""


def truth(item):
    if item == b"":
        return False
    if item == b"\x01":
        return True
    raise Refused


def number(item):
    """The number that an item is: its lowest byte first, the highest bit
    of the last byte its sign, and no byte that it could do without."""
    if len(item) > NUMBER_MAX:
        raise Refused
    if not item:
        return 0
    if item[-1] & 0x7f == 0 and (len(item) == 1 or item[-2] & 0x80 == 0):
        raise Refused
    size = int.from_bytes(item, "little") & ~(0x80 << 8 * (len(item) - 1))
    return -size if item[-1] & 0x80 else size


def written(value):
    """A number, or a truth, as an item."""
    value = int(value)
    if not -2 ** 63 < value < 2 ** 63:
        raise Refused
    size = abs(value)
    item = bytearray(size.to_bytes((size.bit_length() + 7) // 8, "little"))
    if item and item[-1] & 0x80:
        item.append(0)
    if value < 0:
        item[-1] |= 0x80
    return bytes(item)


class Machine:
    """A program in the middle of its run."""

    def __init__(self, given, height, age, keys, digests):
        self.stack = list(given)
        self.aside = []
        self.height, self.age, self.keys = height, age, keys
        self.digests = digests
        # For each SCRIPT_IF or SCRIPT_NOTIF that is open: whether its part
        # runs, and whether it has had its SCRIPT_ELSE.
        self.open = []
        self.wanted = set()
        if len(self.stack) > STACK_MAX:
            raise Refused

    def runs(self):
        return all(part for part, _ in self.open)

    def take(self):
        if not self.stack:
            raise Refused
        return self.stack.pop()

    def put(self, item):
        if len(item) > ITEM_MAX or len(self.stack) + len(self.aside) == STACK_MAX:
            raise Refused
        self.stack.append(item)

    def under(self, count):
        """The item that lies so many items under the top one."""
        if not 0 <= count < len(self.stack):
            raise Refused
        return len(self.stack) - 1 - count

    def copy(self, count):
        self.put(self.stack[self.under(count)])

    def item(self, item):
        if self.runs():
            self.put(item)

    def operation(self, code):
        if code in (IF, NOTIF):
            if len(self.open) == NESTED_MAX:
                raise Refused
            part = False
            if self.runs():
                part = truth(self.take()) == (code == IF)
            self.open.append([part, False])
        elif code == ELSE:
            if not self.open or self.open[-1][1]:
                raise Refused
            self.open[-1] = [not self.open[-1][0], True]
            # The part of an inner one runs only where the outer ones do,
            # which runs() sees to: a part that was never taken stays so.
        elif code == ENDIF:
            if not self.open:
                raise Refused
            self.open.pop()
        elif code not in STEPS:
            raise Refused
        elif self.runs():
            self.step(code)

    def signed(self, key):
        if len(key) != DIGEST_BYTES:
            raise Refused
        if key in self.keys:
            self.wanted.add(key)
        return key in self.keys

    def step(self, code):
        stack = self.stack
        if code == NOP:
            pass
        elif code == VERIFY:
            if not truth(self.take()):
                raise Refused
        elif code == RETURN:
            raise Refused
        elif code == TOALTSTACK:
            self.aside.append(self.take())
        elif code == FROMALTSTACK:
            if not self.aside:
                raise Refused
            stack.append(self.aside.pop())
        elif code == DROP2:
            self.take()
            self.take()
        elif code == DUP2:
            self.copy(1)
            self.copy(1)
        elif code == DUP3:
            self.copy(2)
            self.copy(2)
            self.copy(2)
        elif code == OVER2:
            self.copy(3)
            self.copy(3)
        elif code == ROT2:
            stack.append(stack.pop(self.under(5)))
            stack.append(stack.pop(self.under(5)))
        elif code == SWAP2:
            stack.append(stack.pop(self.under(3)))
            stack.append(stack.pop(self.under(3)))
        elif code == IFDUP:
            if truth(stack[self.under(0)]):
                self.copy(0)
        elif code == DEPTH:
            self.put(written(len(stack)))
        elif code == DROP:
            self.take()
        elif code == DUP:
            self.copy(0)
        elif code == NIP:
            del stack[self.under(1)]
        elif code == OVER:
            self.copy(1)
        elif code == PICK:
            self.copy(number(self.take()))
        elif code == ROLL:
            stack.append(stack.pop(self.under(number(self.take()))))
        elif code == ROT:
            stack.append(stack.pop(self.under(2)))
        elif code == SWAP:
            stack.append(stack.pop(self.under(1)))
        elif code == TUCK:
            stack.insert(self.under(1), stack[self.under(0)])
            if len(stack) + len(self.aside) > STACK_MAX:
                raise Refused
        elif code == CAT:
            b, a = self.take(), self.take()
            self.put(a + b)
        elif code == SIZE:
            self.put(written(len(stack[self.under(0)])))
        elif code in (EQUAL, EQUALVERIFY):
            self.result(self.take() == self.take(), code == EQUALVERIFY)
        elif code in (ADD1, SUB1, NEGATE, ABS, NOT, NOTEQUAL0):
            a = number(self.take())
            self.put(written({ADD1: a + 1, SUB1: a - 1, NEGATE: -a, ABS: abs(a), NOT: a == 0,
                              NOTEQUAL0: a != 0}[code]))
        elif code == WITHIN:
            c, b, a = number(self.take()), number(self.take()), number(self.take())
            self.put(written(b <= a < c))
        elif code == SHAKE256:
            if self.digests == 0:
                raise Refused
            self.digests -= 1
            self.put(shake_256(self.take()).digest(DIGEST_BYTES))
        elif code in (CHECKSIG, CHECKSIGVERIFY):
            self.result(self.signed(self.take()), code == CHECKSIGVERIFY)
        elif code in (CHECKMULTISIG, CHECKMULTISIGVERIFY):
            count = number(self.take())
            # The keys, and under them the number that is wanted.
            if not 0 <= count < len(stack):
                raise Refused
            found = sum([self.signed(self.take()) for _ in range(count)])
            wanted = number(self.take())
            if not 0 <= wanted <= count:
                raise Refused
            self.result(found == wanted, code == CHECKMULTISIGVERIFY)
        elif code in (CHECKHEIGHTVERIFY, CHECKAGEVERIFY):
            least = number(stack[self.under(0)])
            if least < 0 or (self.height if code == CHECKHEIGHTVERIFY else self.age) < least:
                raise Refused
        else:
            b, a = number(self.take()), number(self.take())
            if code == NUMEQUALVERIFY:
                self.result(a == b, True)
            else:
                self.put(written({
                    ADD: a + b, SUB: a - b, BOOLAND: a != 0 and b != 0,
                    BOOLOR: a != 0 or b != 0, NUMEQUAL: a == b, NUMNOTEQUAL: a != b,
                    LESSTHAN: a < b, GREATERTHAN: a > b, LESSTHANOREQUAL: a <= b,
                    GREATERTHANOREQUAL: a >= b, MIN: min(a, b), MAX: max(a, b)}[code]))

    def result(self, holds, has_to):
        """A truth for the stack, or one that has to hold."""
        if not has_to:
            self.put(written(holds))
        elif not holds:
            raise Refused

    def spends(self):
        return not self.open and self.stack == [b"\x01"]


def items_of(given):
    """The items that a string of lengths and bytes holds."""
    items = []
    at = 0
    while at < len(given):
        length = given[at]
        at += 1
        if length > ITEM_MAX or length > len(given) - at:
            raise Refused
        items.append(given[at:at + length])
        at += length
    return items


def walk(program, given, height, age, keys):
    """A program run to its last byte: the machine as it then is."""
    if len(program) > PROGRAM_MAX:
        raise Refused
    digests = (len(program) + len(given) + DIGEST_EVERY - 1) // DIGEST_EVERY
    machine = Machine(items_of(given), height, age, keys, digests)
    at = 0
    while at < len(program):
        code = program[at]
        at += 1
        if code <= PUSHDATA1:
            length = code
            if code == PUSHDATA1:
                if at == len(program) or not DIRECT_MAX < program[at] <= ITEM_MAX:
                    raise Refused
                length = program[at]
                at += 1
            if length > len(program) - at:
                raise Refused
            item = program[at:at + length]
            at += length
            # An item that has an operation of its own is not written out.
            if len(item) == 1 and (1 <= item[0] <= 16 or item[0] == 0x81):
                raise Refused
            machine.item(item)
        elif code == NEGATE1 or 0x51 <= code <= 0x60:
            machine.item(written(-1 if code == NEGATE1 else code - 0x50))
        else:
            machine.operation(code)
    return machine


def run(program, given, height=0, age=0, keys=()):
    """Whether a program spends, and the keys that it asked for among those
    that signed."""
    try:
        machine = walk(program, given, height, age, keys)
        return machine.spends(), machine.wanted
    except Refused:
        return False, set()


# What the cases are written with.

def push(item):
    """An item, put into a program in the fewest bytes."""
    assert len(item) <= ITEM_MAX
    if len(item) == 1 and 1 <= item[0] <= 16:
        return bytes([0x50 + item[0]])
    if item == b"\x81":
        return bytes([NEGATE1])
    if len(item) <= DIRECT_MAX:
        return bytes([len(item)]) + item
    return bytes([PUSHDATA1, len(item)]) + item


class Raw:
    """Bytes of a program as they are."""

    def __init__(self, text):
        self.bytes = bytes.fromhex(text)


def code(*parts):
    """A program: a number is an operation, a string of bytes an item."""
    return b"".join(bytes([part]) if isinstance(part, int) else part.bytes
                    if isinstance(part, Raw) else push(part) for part in parts)


def given(*items):
    return b"".join(bytes([len(item)]) + item for item in items)


def n(value):
    return written(value)


T = b"\x01"
F = b""

def named(key):
    """The digest of a public key, which a program names the key by."""
    return keccak.cshake256_named(key, DIGEST_BYTES, b"FlowCoin key")


# The public keys of the tests, in the ascending order of their digests,
# and those digests, which is what the programs below write for a key: the
# table of a case is the first so many of them. A key of the tests is no
# key of SQIsign. To a program it is bytes.
PUBLIC = sorted((shake_256(b"FlowCoin script test key" + bytes([i])).digest(KEY_BYTES)
                 for i in range(20)), key=named)
KEYS = [named(key) for key in PUBLIC]


def absent(i):
    """The digest of a key that is in no table, next to that of key i."""
    return KEYS[i][:63] + bytes([KEYS[i][63] ^ 1])


def digest(item):
    return shake_256(item).digest(DIGEST_BYTES)


def pattern(length, start=0):
    return bytes((167 * i + 13) & 0xff for i in range(start, start + length))


A, B, C, D, E, G = b"\xaa", b"\xbb\xbb", b"\xcc\xcc\xcc", b"\xdd" * 4, b"\xee" * 5, b"\x99" * 6

# name, program, given, height, age, signers, whether it spends.
HAND = []


def case(name, program, spends, items=b"", height=0, age=0, signers=0):
    HAND.append((name, program, items, height, age, signers, spends))


def left(*items):
    """A program that spends if the stack holds these items, from the
    lowest to the top one, and nothing else."""
    parts = []
    for item in reversed(items):
        parts += [item, EQUALVERIFY]
    return code(*parts, DEPTH, NOT)


# How a program ends.
case("true", code(T), True)
case("nothing", b"", False)
case("given true", b"", True, given(T))
case("false", code(F), False)
case("two", code(T, T), False)
case("two given", b"", False, given(T, T))
case("a number that is not one", code(n(2)), False)
case("minus one", code(n(-1)), False)
case("a one of two bytes", code(b"\x01\x00"), False)
case("a zero of one byte", code(b"\x00"), False)
case("a zero with a sign", code(b"\x80"), False)
case("true under false", code(T, F), False)
case("false under true", code(F, T), False)
case("what the second stack holds does not count", code(T, F, TOALTSTACK), True)
case("a truth on the second stack alone", code(T, TOALTSTACK), False)

# Items, each written in the fewest bytes.
for value in list(range(1, 17)) + [-1]:
    case("the number %d" % value, bytes([0x50 + value if value > 0 else NEGATE1]) +
         code(EQUAL), True, given(n(value)))
    case("the number %d written out" % value, code(F, DROP, Raw("01" + n(value).hex()), DROP, T),
         False)
    case("the number %d written out where nothing runs" % value,
         code(F, IF, Raw("01" + n(value).hex()), ENDIF, T), False)
case("the number 17", code(Raw("0111"), n(17), EQUAL), True)
case("a zero written out", code(Raw("0100"), SIZE, T, EQUALVERIFY, DROP, T), True)
case("the byte before minus one", code(Raw("0180"), SIZE, T, EQUALVERIFY, DROP, T), True)
case("the byte after minus one", code(Raw("0182"), n(-2), EQUAL), True)
case("an item of 75 bytes", code(pattern(75), SIZE, n(75), EQUALVERIFY, DROP, T), True)
case("an item of 76 bytes", code(pattern(76), SIZE, n(76), EQUALVERIFY, DROP, T), True)
case("an item of 76 bytes begins with its length",
     code(Raw("4c4c" + pattern(76).hex()), DROP, T), True)
case("the longest item", code(pattern(128), SIZE, n(128), EQUALVERIFY, DROP, T), True)
case("an item of 129 bytes", code(Raw("4c81" + pattern(129).hex()), DROP, T), False)
case("an item of 255 bytes", code(Raw("4cff" + pattern(255).hex()), DROP, T), False)
case("75 bytes the long way", code(Raw("4c4b" + pattern(75).hex()), DROP, T), False)
case("no bytes the long way", code(Raw("4c00"), DROP, T), False)
case("no bytes the long way where nothing runs", code(F, IF, Raw("4c00"), ENDIF, T), False)
case("a length and nothing after", code(T, Raw("4c")), False)
case("a long item cut off", code(T, Raw("4c4c" + pattern(75).hex())), False)
case("an item cut off", code(T, Raw("03aabb")), False)
case("an item that ends the program", code(F, DROP, T), True)
case("no bytes of an item", code(T, Raw("02")), False)
case("an item of two lengths", code(T, Raw("4d0100aa")), False)
case("an item of four lengths", code(T, Raw("4e01000000aa")), False)

# Every byte that is no item: as the last of a program that would spend
# without it, and in a part that does not run. One that is an operation is
# not minded there, whatever it would do.
for byte in range(0x4d, 0x100):
    known = byte in STEPS + [IF, NOTIF, ELSE, ENDIF, NEGATE1] + list(range(0x51, 0x61))
    if byte in (IF, NOTIF, ELSE, ENDIF):
        continue
    if not known:
        case("the byte %02x" % byte, code(T, byte), False)
    case("the byte %02x where nothing runs" % byte, code(F, IF, byte, ENDIF, T), known)
    case("the byte %02x where nothing runs any more" % byte, code(T, IF, ELSE, byte, ENDIF, T),
         known)

# Nothing, and parts that run or do not.
case("nop", code(T, NOP), True)
case("nop takes nothing", code(NOP, T), True)
case("if true", code(T, IF, T, ENDIF), True)
case("if false", code(F, IF, T, ENDIF), False)
case("if false runs the rest", code(F, IF, F, ENDIF, T), True)
case("if true or else", code(T, IF, T, ELSE, F, ENDIF), True)
case("if false or else", code(F, IF, F, ELSE, T, ENDIF), True)
case("if true takes no else", code(T, IF, F, ELSE, T, ENDIF), False)
case("if false takes no first part", code(F, IF, T, ELSE, F, ENDIF), False)
case("notif false", code(F, NOTIF, T, ENDIF), True)
case("notif true", code(T, NOTIF, T, ENDIF), False)
case("notif true runs the rest", code(T, NOTIF, F, ENDIF, T), True)
case("notif false or else", code(F, NOTIF, T, ELSE, F, ENDIF), True)
case("notif true or else", code(T, NOTIF, F, ELSE, T, ENDIF), True)
case("notif false takes no else", code(F, NOTIF, F, ELSE, T, ENDIF), False)
case("notif true takes no first part", code(T, NOTIF, T, ELSE, F, ENDIF), False)
for name, start in (("if", IF), ("notif", NOTIF)):
    case(name + " of what is no truth", code(n(2), start, ENDIF, T), False)
    case(name + " of minus one", code(n(-1), start, ENDIF, T), False)
    case(name + " of a zero of one byte", code(b"\x00", start, ENDIF, T), False)
    case(name + " of nothing there", code(start, ENDIF, T), False)
    case(name + " without end", code(T, T, start), False)
    case(name + " that does not run", code(F, IF, start, ENDIF, ENDIF, T), True)
    case(name + " that does not run takes nothing", code(T, F, IF, start, ENDIF, ENDIF), True)
    case(name + " seventeen deep", code(*([F if start == NOTIF else T, start] * 17 + [T] +
                                          [ENDIF] * 17)), False)
    case(name + " sixteen deep", code(*([F if start == NOTIF else T, start] * 16 + [T] +
                                        [ENDIF] * 16)), True)
case("else without if", code(T, ELSE), False)
case("end without if", code(T, ENDIF), False)
case("end twice", code(T, T, IF, ENDIF, ENDIF), False)
case("else twice", code(T, IF, T, ELSE, DROP, ELSE, T, ENDIF), False)
case("else twice where nothing runs", code(F, IF, ELSE, ELSE, ENDIF, T), False)
case("else again after an end", code(T, IF, ELSE, ENDIF, T, IF, ELSE, ENDIF, T), True)
case("an inner else again after an end",
     code(T, IF, T, IF, ELSE, ENDIF, T, IF, ELSE, ENDIF, ELSE, ENDIF, T), True)
case("what does not run is not done", code(F, IF, DROP, DROP, PICK, VERIFY, RETURN, ENDIF, T),
     True)
case("an item that does not run", code(F, IF, F, pattern(128), n(5), ENDIF, T), True)
case("an inner else wakes nothing", code(F, IF, T, IF, ELSE, F, ENDIF, ELSE, T, ENDIF), True)
case("an inner end wakes nothing", code(F, IF, T, IF, F, ENDIF, F, ELSE, T, ENDIF), True)
case("an inner part under a part that runs", code(T, IF, F, IF, F, ELSE, T, ENDIF, ENDIF), True)
case("an inner part that runs", code(T, IF, T, IF, T, ELSE, F, ENDIF, ENDIF), True)
case("the rest after an inner end", code(T, IF, F, IF, F, ENDIF, T, ENDIF), True)
case("an inner end is not the outer", code(T, T, IF, F, IF, ENDIF, ENDIF), True)
case("an inner if without its end", code(T, IF, T, IF, T, ENDIF), False)
case("seventeen deep where nothing runs", code(F, IF, *([IF] * 16 + [ENDIF] * 17), T), False)
case("sixteen deep where nothing runs", code(F, IF, *([IF] * 15 + [ENDIF] * 16), T), True)
case("sixteen deep and the else of each", code(*([F, IF, ELSE] * 16 + [T] + [ENDIF] * 16)), True)
case("verify true", code(T, VERIFY, T), True)
case("verify false", code(F, VERIFY, T), False)
case("verify what is no truth", code(n(2), VERIFY, T), False)
case("verify nothing there", code(VERIFY, T), False)
case("verify takes the truth", code(T, T, VERIFY), True)
case("return", code(T, RETURN), False)
case("return first", code(RETURN, T), False)
case("return where nothing runs", code(F, IF, RETURN, ENDIF, T), True)

# The stack: what each operation makes of the items, and what it needs.
ITEMS = (A, B, C, D, E, G)
SHAPES = [
    # The operation, the items that it needs, and what it makes of them.
    (DROP2, "2drop", 2, lambda a, b: ()),
    (DUP2, "2dup", 2, lambda a, b: (a, b, a, b)),
    (DUP3, "3dup", 3, lambda a, b, c: (a, b, c, a, b, c)),
    (OVER2, "2over", 4, lambda a, b, c, d: (a, b, c, d, a, b)),
    (ROT2, "2rot", 6, lambda a, b, c, d, e, f: (c, d, e, f, a, b)),
    (SWAP2, "2swap", 4, lambda a, b, c, d: (c, d, a, b)),
    (DROP, "drop", 1, lambda a: ()),
    (DUP, "dup", 1, lambda a: (a, a)),
    (NIP, "nip", 2, lambda a, b: (b,)),
    (OVER, "over", 2, lambda a, b: (a, b, a)),
    (ROT, "rot", 3, lambda a, b, c: (b, c, a)),
    (SWAP, "swap", 2, lambda a, b: (b, a)),
    (TUCK, "tuck", 2, lambda a, b: (b, a, b)),
]
for operation, name, needs, makes in SHAPES:
    taken = ITEMS[:needs]
    case(name, code(operation) + left(*makes(*taken)), True, given(*taken))
    # An item more under them stays as it was.
    case(name + " keeps what was under", code(operation) + left(T, *makes(*taken)), True,
         given(T, *taken))
    case(name + " an item short", code(operation, *([DROP] * 8), T), False, given(*taken[1:]))
    grows = len(makes(*taken)) - needs
    if grows > 0:
        # As many items as the stack holds after it, and one more.
        fill = [T] * (STACK_MAX - needs - grows)
        case(name + " to a full stack", code(operation, *([DROP] * (STACK_MAX - 1))), True,
             given(*fill, *([T] * needs)))
        case(name + " beyond a full stack", code(operation, *([DROP] * STACK_MAX)), False,
             given(*fill, T, *([T] * needs)))
case("ifdup true", code(IFDUP) + left(T, T), True, given(T))
case("ifdup false", code(IFDUP) + left(F), True, given(F))
case("ifdup of what is no truth", code(IFDUP, DROP, DROP, T), False, given(n(2)))
case("ifdup of nothing there", code(IFDUP, T), False)
case("ifdup on a full stack", code(IFDUP, *([DROP] * STACK_MAX)), False, given(*([T] * 64)))
case("ifdup false on a full stack", code(IFDUP, *([DROP] * (STACK_MAX - 1)), NOT), True,
     given(*([F] * 64)))
case("depth of nothing", code(DEPTH, NOT), True)
case("depth of three", code(DEPTH) + left(A, B, C, n(3)), True, given(A, B, C))
case("depth does not count the second stack",
     code(TOALTSTACK, TOALTSTACK, DEPTH, T, EQUALVERIFY, DROP, T), True, given(A, B, C))
case("depth of a stack with room for two", code(DEPTH, n(62), EQUALVERIFY, *([DROP] * 61)),
     True, given(*([T] * 62)))
case("depth to a full stack", code(DEPTH, *([DROP] * 63)), True, given(T, *([F] * 62)))
case("depth on a full stack", code(DEPTH, *([DROP] * 64)), False, given(*([T] * 64)))
case("pick the top", code(F, PICK) + left(A, A), True, given(A))
case("pick the third", code(n(2), PICK) + left(A, B, C, A), True, given(A, B, C))
case("pick the second", code(T, PICK) + left(A, B, C, B), True, given(A, B, C))
case("pick below the stack", code(n(3), PICK, *([DROP] * 4), T), False, given(A, B, C))
case("pick above the stack", code(n(-1), PICK, *([DROP] * 4), T), False, given(A, B, C))
case("pick by a large number", code(n(2 ** 32), PICK, *([DROP] * 4), T), False, given(A, B, C))
case("pick by a larger number", code(n(2 ** 62), PICK, *([DROP] * 4), T), False, given(A, B, C))
case("pick by what is no number", code(Raw("020200"), PICK, *([DROP] * 4), T), False,
     given(A, B, C))
case("pick without a number", code(PICK, T), False)
case("pick of nothing", code(F, PICK, T), False)
case("pick on a full stack", code(F, PICK, *([DROP] * 63)), True, given(*([T] * 63)))
case("a number on a full stack", code(F, PICK, *([DROP] * 64)), False, given(*([T] * 64)))
case("roll the third", code(n(2), ROLL) + left(B, C, A), True, given(A, B, C))
case("roll the second", code(T, ROLL) + left(A, C, B), True, given(A, B, C))
case("roll the top", code(F, ROLL) + left(A, B, C), True, given(A, B, C))
case("roll below the stack", code(n(3), ROLL, *([DROP] * 3), T), False, given(A, B, C))
case("roll above the stack", code(n(-1), ROLL, *([DROP] * 3), T), False, given(A, B, C))
case("roll by a large number", code(n(2 ** 32 + 1), ROLL, *([DROP] * 3), T), False,
     given(A, B, C))
case("roll by what is no number", code(pattern(9), ROLL, *([DROP] * 3), T), False,
     given(A, B, C))
case("roll without a number", code(ROLL, T), False)
case("roll of nothing", code(F, ROLL, T), False)
case("roll keeps what was under", code(T, ROLL) + left(T, A, C, B), True, given(T, A, B, C))

# The second stack.
case("to the second stack and back", code(TOALTSTACK, FROMALTSTACK) + left(A, B), True,
     given(A, B))
case("the second stack gives back what came last",
     code(TOALTSTACK, TOALTSTACK, TOALTSTACK, FROMALTSTACK, FROMALTSTACK, FROMALTSTACK) +
     left(A, B, C), True, given(A, B, C))
case("the second stack keeps an item out of the way",
     code(TOALTSTACK, SWAP, FROMALTSTACK) + left(B, A, C), True, given(A, B, C))
case("items between the two stacks",
     code(TOALTSTACK, TOALTSTACK, D, FROMALTSTACK, E, FROMALTSTACK) + left(A, D, B, E, C), True,
     given(A, B, C))
case("to the second stack of nothing", code(TOALTSTACK, T), False)
case("from a second stack of nothing", code(FROMALTSTACK), False, given(T))
case("from the second stack once too often",
     code(T, TOALTSTACK, FROMALTSTACK, FROMALTSTACK), False)
case("the two stacks hold a full stack together",
     code(*([TOALTSTACK] * 30), DUP, *([DROP] * 34)), False, given(*([T] * 64)))
case("the two stacks hold a full stack together and no more",
     code(*([TOALTSTACK] * 30), DUP, *([DROP] * 33)), True, given(*([T] * 63)))
case("a full second stack",
     code(*([TOALTSTACK] * 64), T), False, given(*([T] * 64)))
case("a second stack that is full but for one",
     code(*([TOALTSTACK] * 63), T), True, given(*([T] * 63)))
case("a full stack moved over and back",
     code(*([TOALTSTACK] * 64), *([FROMALTSTACK] * 64), *([DROP] * 63)), True,
     given(T, *([F] * 63)))
case("items that come back in their order",
     code(*([TOALTSTACK] * 5), *([FROMALTSTACK] * 5)) + left(A, B, C, D, E), True,
     given(A, B, C, D, E))

# As many items as a stack holds, and one more.
case("a full stack", code(*([T] * 64 + [DROP] * 63)), True)
case("more than a full stack", code(*([T] * 65 + [DROP] * 64)), False)
case("a full stack of numbers", code(*([n(5)] * 64 + [DROP] * 63), T, EQUAL), False)
case("a full stack given", code(*([DROP] * 63)), True, given(*([T] * 64)))
case("more than a full stack given", code(*([DROP] * 64)), False, given(*([T] * 65)))
case("size on a full stack", code(SIZE, *([DROP] * 64)), False, given(*([T] * 64)))
case("minus one on a full stack", code(NEGATE1, *([DROP] * 64)), False, given(*([T] * 64)))

# What is given.
case("an empty item given", code(NOT), True, given(F))
case("an item given too long", code(DROP, T), False, bytes([129]) + pattern(129))
case("the longest item given", code(DROP, T), True, given(pattern(128)))
case("an item given cut off", code(DROP, T), False, bytes([5]) + b"\x01\x02\x03")
case("a length given and nothing after", code(DROP, DROP, T), False, given(A) + bytes([1]))
case("a number given the long way", code(n(5), EQUAL), True, given(n(5)))

# Lengths and joining.
case("size", code(pattern(5), SIZE) + left(pattern(5), n(5)), True)
case("size of nothing there", code(SIZE, T), False)
case("size of no bytes", code(F, SIZE) + left(F, F), True)
case("size of the longest", code(pattern(128), SIZE, n(128), EQUALVERIFY, DROP, T), True)
case("cat", code(A, B, CAT, A + B, EQUAL), True)
case("cat the other way round", code(B, A, CAT, A + B, EQUAL), False)
case("cat to the longest", code(pattern(64), pattern(64, 64), CAT, pattern(128), EQUAL), True)
case("cat beyond the longest", code(pattern(64), pattern(65), CAT, DROP, T), False)
case("cat beyond the longest by the first", code(pattern(128), A, CAT, DROP, T), False)
case("cat nothing", code(F, F, CAT, NOT), True)
case("cat to nothing", code(F, B, CAT, B, EQUAL), True)
case("cat of one", code(A, CAT, T), False)
case("cat keeps what was under", code(T, A, B, CAT, DROP), True)

# The same bytes.
for name, check, tail in (("equal", EQUAL, []), ("equalverify", EQUALVERIFY, [T])):
    case(name, code(C, C, check, *tail), True)
    case(name + " but for a byte", code(C, b"\xcc\xcc\xcd", check, *tail), False)
    case(name + " but for the first byte", code(C, b"\xcd\xcc\xcc", check, *tail), False)
    case(name + " but longer", code(C, C + b"\x00", check, *tail), False)
    case(name + " but shorter", code(C + b"\x00", C, check, *tail), False)
    case(name + " nothing", code(F, F, check, *tail), True)
    case(name + " of one", code(T, check, T), False)
    case(name + " of none", code(check, T), False)
case("equal says false", code(A, B, EQUAL, NOT), True)
case("equal keeps what was under", code(T, A, A, EQUAL, BOOLAND), True)
case("equalverify puts nothing there", code(A, A, EQUALVERIFY, DEPTH, NOT), True)
case("equalverify keeps what was under", code(T, A, A, EQUALVERIFY), True)

# Numbers: what is one, and what is not.
NUMBERS = [0, 1, -1, 2, -2, 127, -127, 128, -128, 255, -255, 256, -256, 32767, -32768, 2 ** 31,
           -(2 ** 31), 2 ** 32 + 5, -(2 ** 55), 2 ** 62, 2 ** 63 - 1, -(2 ** 63 - 1)]
for value in NUMBERS:
    # A number that is written and read comes to itself.
    case("the number %d read" % value, code(F, ADD, n(value), EQUAL), True, given(n(value)))
NOT_NUMBERS = [("a zero of one byte", b"\x00"), ("a zero with a sign", b"\x80"),
               ("a byte to spare", b"\x05\x00"), ("a byte to spare for a sign", b"\x05\x80"),
               ("two bytes to spare", b"\x05\x00\x00"), ("nine bytes", pattern(9)),
               ("nine bytes of which the last is a zero", pattern(8) + b"\x00"),
               ("the longest item", pattern(128))]
for name, item in NOT_NUMBERS:
    case("add to " + name, code(T, ADD, DROP, T), False, given(item))
    case("add " + name, code(T, SWAP, ADD, DROP, T), False, given(item))
for name, item, value in (("a byte for the sign alone", b"\xff\x00", 255),
                          ("a byte for a minus alone", b"\xff\x80", -255),
                          ("128", b"\x80\x00", 128), ("minus 128", b"\x80\x80", -128),
                          ("eight bytes", b"\xff" * 7 + b"\x7f", 2 ** 63 - 1),
                          ("eight bytes with a sign", b"\xff" * 8, -(2 ** 63 - 1))):
    case("the number of " + name, code(F, ADD, n(value), EQUAL), True, given(item))

# What an operation makes of one number, of two, and of three.
SMALL = [0, 1, -1, 2, -2, 5, -5, 127, 128, -128, 255, 256, 65535, -65536]
LARGE = [2 ** 62, -(2 ** 62), 2 ** 63 - 1, -(2 ** 63 - 1), 2 ** 63 - 2, -(2 ** 63 - 2)]
ONE = [(ADD1, "1add", lambda a: a + 1), (SUB1, "1sub", lambda a: a - 1),
       (NEGATE, "negate", lambda a: -a), (ABS, "abs", abs), (NOT, "not", lambda a: a == 0),
       (NOTEQUAL0, "0notequal", lambda a: a != 0)]
TWO = [(ADD, "add", lambda a, b: a + b), (SUB, "sub", lambda a, b: a - b),
       (BOOLAND, "booland", lambda a, b: a != 0 and b != 0),
       (BOOLOR, "boolor", lambda a, b: a != 0 or b != 0),
       (NUMEQUAL, "numequal", lambda a, b: a == b),
       (NUMNOTEQUAL, "numnotequal", lambda a, b: a != b),
       (LESSTHAN, "lessthan", lambda a, b: a < b),
       (GREATERTHAN, "greaterthan", lambda a, b: a > b),
       (LESSTHANOREQUAL, "lessthanorequal", lambda a, b: a <= b),
       (GREATERTHANOREQUAL, "greaterthanorequal", lambda a, b: a >= b),
       (MIN, "min", min), (MAX, "max", max)]


def fits(value):
    return -2 ** 63 < int(value) < 2 ** 63


for operation, name, of in ONE:
    for a in SMALL + LARGE:
        result = of(a)
        if fits(result):
            case("%s of %d" % (name, a), code(n(a), operation, n(result), EQUAL), True)
        else:
            case("%s of %d" % (name, a), code(n(a), operation, DROP, T), False)
    case(name + " of nothing there", code(operation, T), False)
    case(name + " of what is no number", code(b"\x00", operation, DROP, T), False)
    case(name + " keeps what was under", code(T, n(7), operation, DROP), True)
PAIRS = [(a, b) for a in (0, 1, -1, 2, -2, 255, -256) for b in (0, 1, -1, 2, 255, -256)]
PAIRS += [(2 ** 63 - 1, 1), (2 ** 63 - 1, -1), (2 ** 63 - 2, 1), (-(2 ** 63 - 1), 1),
          (-(2 ** 63 - 1), -1), (2 ** 63 - 1, 2 ** 63 - 1), (-(2 ** 63 - 1), -(2 ** 63 - 1)),
          (2 ** 63 - 1, -(2 ** 63 - 1)), (2 ** 62, 2 ** 62), (-(2 ** 62), -(2 ** 62)),
          (2 ** 62, -(2 ** 62)), (2 ** 62 - 1, 2 ** 62), (1, 2 ** 63 - 1), (-2, 2 ** 63 - 1),
          (3, 2 ** 40), (2 ** 40, 3)]
for operation, name, of in TWO:
    for a, b in PAIRS:
        result = of(a, b)
        if fits(result):
            case("%s of %d and %d" % (name, a, b), code(n(a), n(b), operation, n(result), EQUAL),
                 True)
        else:
            case("%s of %d and %d" % (name, a, b), code(n(a), n(b), operation, DROP, T), False)
    case(name + " of one", code(n(5), operation, T), False)
    case(name + " of none", code(operation, T), False)
    case(name + " of what is no number", code(b"\x00", n(5), operation, DROP, T), False)
    case(name + " with what is no number", code(n(5), b"\x00", operation, DROP, T), False)
    case(name + " keeps what was under", code(T, n(7), n(7), operation, DROP), True)
for a, b in PAIRS:
    case("numequalverify of %d and %d" % (a, b), code(n(a), n(b), NUMEQUALVERIFY, T), a == b)
case("numequalverify puts nothing there", code(n(5), n(5), NUMEQUALVERIFY, DEPTH, NOT), True)
case("numequalverify of one", code(n(5), NUMEQUALVERIFY, T), False)
case("numequalverify of what is no number", code(b"\x00", b"\x00", NUMEQUALVERIFY, T), False)
case("numequal is not equal", code(b"\x00", b"\x00", EQUAL), True)
for a, low, high in ((5, 5, 6), (5, 6, 7), (5, 4, 5), (5, 4, 6), (5, 5, 5), (-1, -1, 0),
                     (-2, -1, 0), (0, -(2 ** 63 - 1), 2 ** 63 - 1), (2 ** 63 - 1, 0, 2 ** 63 - 1),
                     (-(2 ** 63 - 1), -(2 ** 63 - 1), 0), (7, 9, 3)):
    case("%d within %d and %d" % (a, low, high), code(n(a), n(low), n(high), WITHIN),
         low <= a < high)
    case("%d not within %d and %d" % (a, low, high), code(n(a), n(low), n(high), WITHIN, NOT),
         not low <= a < high)
case("within of two", code(n(1), n(2), WITHIN, T), False)
case("within of what is no number", code(b"\x00", n(0), n(9), WITHIN, DROP, T), False)
case("within what is no number", code(n(5), b"\x00", n(9), WITHIN, DROP, T), False)
case("within up to what is no number", code(n(5), n(0), b"\x00", WITHIN, DROP, T), False)
case("within keeps what was under", code(T, n(5), n(0), n(9), WITHIN, BOOLAND), True)

# Digests, and how many a program may compute: one for every 64 bytes of
# it and of what it is given, a part of 64 counting as a whole.
for item in (F, A, pattern(32), pattern(64), pattern(128)):
    case("shake256 of %d" % len(item), code(item, SHAKE256, digest(item), EQUAL), True)
case("shake256 of nothing there", code(SHAKE256, T), False)
case("shake256 keeps what was under", code(T, A, SHAKE256, DROP), True)
# An item of 59 bytes, two digests, and two bytes that leave a truth: 64
# bytes of program, and with an item that is a byte longer 65.
case("two digests in 64 bytes", code(pattern(59), SHAKE256, SHAKE256, DROP, T), False)
case("two digests in 65 bytes", code(pattern(60), SHAKE256, SHAKE256, DROP, T), True)
case("two digests in 65 bytes with what is given", code(SHAKE256, SHAKE256, DROP, T), True,
     given(pattern(60)))
case("two digests in 64 bytes with what is given", code(SHAKE256, SHAKE256, DROP, T), False,
     given(pattern(59)))
# Three digests of an item that is given: with it, 128 and 129 bytes.
case("three digests in 128 bytes", code(SHAKE256, SHAKE256, SHAKE256, DROP, T), False,
     given(pattern(122)))
case("three digests in 129 bytes", code(SHAKE256, SHAKE256, SHAKE256, DROP, T), True,
     given(pattern(123)))
case("a digest of a digest", code(A, SHAKE256, SHAKE256, digest(digest(A)), EQUAL), True)
case("no digest without a byte", code(SHAKE256), False, b"")

# Keys.
case("signed", code(KEYS[0], CHECKSIG), True, signers=1)
case("not signed", code(KEYS[0], CHECKSIG), False)
case("signed by another", code(absent(0), CHECKSIG), False, signers=1)
case("not signed says false", code(absent(0), CHECKSIG, NOT), True, signers=1)
case("a key too short", code(KEYS[0][:63], CHECKSIG, DROP, T), False, signers=1)
case("a key too long", code(KEYS[0] + b"\x00", CHECKSIG, DROP, T), False, signers=1)
case("signed of nothing there", code(CHECKSIG, T), False, signers=1)
case("signed keeps what was under", code(T, KEYS[0], CHECKSIG, BOOLAND), True, signers=1)
for signers in (2, 3, 7, 8, 9, 16, 17, 20):
    for at in sorted({0, 1, signers // 2, signers - 2, signers - 1}):
        case("key %d of %d" % (at, signers), code(KEYS[at], CHECKSIG), True, signers=signers)
        case("beside key %d of %d" % (at, signers), code(absent(at), CHECKSIG, NOT), True,
             signers=signers)
case("the key after the last", code(KEYS[5], CHECKSIG, NOT), True, signers=5)
case("signed, or else", code(KEYS[0], CHECKSIGVERIFY, T), True, signers=1)
case("not signed, or else", code(KEYS[0], CHECKSIGVERIFY, T), False)
case("signed by another, or else", code(absent(0), CHECKSIGVERIFY, T), False, signers=1)
case("signed, or else, puts nothing there", code(KEYS[0], CHECKSIGVERIFY, DEPTH, NOT), True,
     signers=1)
case("a key too short, or else", code(KEYS[0][:63], CHECKSIGVERIFY, T), False, signers=1)
case("signed, or else, of nothing there", code(CHECKSIGVERIFY, T), False, signers=1)
case("a key asked for where nothing runs", code(F, IF, KEYS[0], CHECKSIG, ENDIF, T), True)

# Some of a number of keys: m, the keys, and how many they are.
THREE = [KEYS[0], KEYS[3], KEYS[9]]
for wanted in range(4):
    for signers in (0, 1, 4, 10):
        found = sum(1 for key in THREE if key in KEYS[:signers])
        case("%d of three with %d of them signed" % (wanted, found),
             code(n(wanted), *THREE, n(3), CHECKMULTISIG), found == wanted, signers=signers)
        case("%d of three with %d of them signed, or else" % (wanted, found),
             code(n(wanted), *THREE, n(3), CHECKMULTISIGVERIFY, T), found == wanted,
             signers=signers)
case("two of three says false", code(n(2), *THREE, n(3), CHECKMULTISIG, NOT), True, signers=1)
case("two of three keeps what was under", code(T, n(2), *THREE, n(3), CHECKMULTISIG, BOOLAND),
     True, signers=4)
case("two of three, or else, puts nothing there",
     code(n(2), *THREE, n(3), CHECKMULTISIGVERIFY, DEPTH, NOT), True, signers=4)
case("none of none", code(F, F, CHECKMULTISIG), True)
case("none of one that did not sign", code(F, KEYS[5], T, CHECKMULTISIG), True, signers=5)
case("none of one that signed", code(F, KEYS[4], T, CHECKMULTISIG), False, signers=5)
case("one of one", code(T, KEYS[4], T, CHECKMULTISIG), True, signers=5)
case("four of three", code(n(4), *THREE, n(3), CHECKMULTISIG, DROP, T), False, signers=10)
case("minus one of three", code(n(-1), *THREE, n(3), CHECKMULTISIG, DROP, T), False, signers=10)
case("of minus one key", code(T, KEYS[0], n(-1), CHECKMULTISIG, DROP, T), False, signers=1)
case("of more keys than there are", code(T, KEYS[0], n(2), CHECKMULTISIG, DROP, T), False,
     signers=1)
case("of the keys and no number wanted", code(KEYS[0], KEYS[1], n(2), CHECKMULTISIG, DROP, T),
     False, signers=2)
case("of keys and nothing else", code(n(2), CHECKMULTISIG, T), False, given(KEYS[0], KEYS[1]),
     signers=2)
case("of one key more than there are items", code(n(3), CHECKMULTISIG, T), False,
     given(KEYS[0], KEYS[1]), signers=2)
case("of many keys more than there are items", code(n(60), CHECKMULTISIG, T), False,
     given(KEYS[0], KEYS[1]), signers=2)
case("of a key too short", code(T, KEYS[0][:63], T, CHECKMULTISIG, DROP, T), False, signers=1)
case("of a key too short under a key", code(T, KEYS[0][:63], KEYS[1], n(2), CHECKMULTISIG, DROP,
                                             T), False, signers=2)
case("of a number of keys that is none", code(T, KEYS[0], b"\x00", CHECKMULTISIG, DROP, T),
     False, signers=1)
case("of a number wanted that is none", code(b"\x00", KEYS[0], T, CHECKMULTISIG, DROP, T), False,
     signers=1)
case("of nothing there", code(CHECKMULTISIG, T), False)
case("of a key twice", code(n(2), KEYS[0], KEYS[0], n(2), CHECKMULTISIG), True, signers=1)
case("fifteen of twenty", code(n(15), *KEYS, n(20), CHECKMULTISIG), True, signers=15)
case("fifteen of twenty with sixteen", code(n(15), *KEYS, n(20), CHECKMULTISIG), False,
     signers=16)
case("two of three by sums", code(KEYS[0], CHECKSIG, KEYS[1], CHECKSIG, ADD, KEYS[2], CHECKSIG,
                                  ADD, n(2), NUMEQUAL), True, signers=2)

# Heights and ages: a number that stays, and a refusal.
for name, check, field in (("height", CHECKHEIGHTVERIFY, "height"),
                           ("age", CHECKAGEVERIFY, "age")):
    other = "age" if field == "height" else "height"
    case(name + " reached", code(n(1000), check, n(1000), EQUAL), True, **{field: 1000})
    case(name + " passed", code(n(1000), check, DROP, T), True, **{field: 1001})
    case(name + " not reached", code(n(1000), check, DROP, T), False, **{field: 999})
    case("any " + name, code(F, check, NOT), True)
    case("the last " + name, code(n(2 ** 32 - 1), check, DROP, T), True, **{field: 2 ** 32 - 1})
    case("one before the last " + name, code(n(2 ** 32 - 1), check, DROP, T), False,
         **{field: 2 ** 32 - 2})
    case("a " + name + " beyond the last", code(n(2 ** 32), check, DROP, T), False,
         **{field: 2 ** 32 - 1})
    case("a " + name + " beyond the last by its low bytes", code(n(2 ** 32 + 5), check, DROP, T),
         False, **{field: 7})
    case("a " + name + " below zero", code(n(-1), check, DROP, T), False, **{field: 7})
    case(name + " is not " + other, code(n(10), check, DROP, T), False, **{field: 9, other: 10})
    case(name + " of what is no number", code(pattern(9), check, DROP, T), False, **{field: 9})
    case(name + " of a zero of one byte", code(b"\x00", check, DROP, T), False, **{field: 9})
    case(name + " of nothing there", code(check, T), False, **{field: 9})
    case(name + " keeps what was under", code(T, n(5), check, DROP), True, **{field: 5})

# What an output is locked with in practice, as Bitcoin's programs have it.
SECRET = pattern(32, 500)
LOCK = code(IF, SIZE, n(32), EQUALVERIFY, SHAKE256, digest(SECRET), EQUALVERIFY, KEYS[1],
            CHECKSIG, ELSE, n(700), CHECKHEIGHTVERIFY, DROP, KEYS[2], CHECKSIG, ENDIF)
case("a secret and a key", LOCK, True, given(SECRET, T), signers=3)
case("a secret and no key", LOCK, False, given(SECRET, T), signers=1)
case("a wrong secret", LOCK, False, given(pattern(32, 501), T), signers=3)
case("a secret too long", LOCK, False, given(SECRET + b"\x00", T), signers=3)
case("the other key in time", LOCK, True, given(F), height=700, signers=3)
case("the other key too early", LOCK, False, given(F), height=699, signers=3)
case("neither part chosen", LOCK, False, b"", height=700, signers=3)
case("a choice that is no truth", LOCK, False, given(n(2)), height=700, signers=3)
AGED = code(n(52560), CHECKAGEVERIFY, DROP, KEYS[0], CHECKSIG)
case("a year old and a key", AGED, True, age=52560, signers=1)
case("not a year old", AGED, False, age=52559, signers=1)
# One key at once, or another when the output is a hundred blocks old.
EITHER = code(KEYS[5], CHECKSIG, IFDUP, NOTIF, KEYS[1], CHECKSIGVERIFY, n(100), CHECKAGEVERIFY,
              NOTEQUAL0, ENDIF)
case("one key at once", EITHER, True, signers=6)
case("the other key when the output is old", EITHER, True, age=100, signers=2)
case("the other key too soon", EITHER, False, age=99, signers=2)
case("neither of the two keys", EITHER, False, age=100, signers=1)
TWO_OF_THREE = code(n(2), KEYS[0], KEYS[1], KEYS[2], n(3), CHECKMULTISIG)
case("two keys of three", TWO_OF_THREE, True, signers=2)
case("one key of three", TWO_OF_THREE, False, signers=1)
case("three keys of three for two", TWO_OF_THREE, False, signers=3)

# One of four keys, as a leaf of a tree of digests. Above the key lie, for
# each level from the highest down, the digest beside the one that is
# reached and whether the one that is reached is the left of the two.
LEAVES = [digest(key) for key in KEYS[4:8]]
PAIRS_OF_LEAVES = [digest(LEAVES[0] + LEAVES[1]), digest(LEAVES[2] + LEAVES[3])]
ROOT = digest(PAIRS_OF_LEAVES[0] + PAIRS_OF_LEAVES[1])
LEVEL = [SWAP, IF, SWAP, ENDIF, CAT, SHAKE256]
TREE = code(n(4), PICK, SHAKE256, *LEVEL, *LEVEL, ROOT, EQUALVERIFY, CHECKSIG)
# The third key: its digest is the left of its pair, which is the right
# of the two pairs.
PATH = given(KEYS[6], PAIRS_OF_LEAVES[0], F, LEAVES[3], T)
case("a key of a tree", TREE, True, PATH, signers=8)
case("a key of a tree that did not sign", TREE, False, PATH, signers=6)
case("a key of no tree", TREE, False, given(KEYS[3], PAIRS_OF_LEAVES[0], F, LEAVES[3], T),
     signers=8)
case("a tree by the wrong side", TREE, False, given(KEYS[6], PAIRS_OF_LEAVES[0], F, LEAVES[3], F),
     signers=8)


class Drawn:
    """Bytes of SHAKE256, to draw cases from."""

    def __init__(self, label):
        self.bytes = shake_256(label).digest(1 << 20)
        self.at = 0

    def below(self, limit):
        value = int.from_bytes(self.bytes[self.at:self.at + 4], "little")
        self.at += 4
        return value % limit

    def take(self, length):
        self.at += length
        return self.bytes[self.at - length:self.at]

    def one_of(self, choices):
        return choices[self.below(len(choices))]


def drawn_item(drawn):
    """An item: mostly a truth or a number, at times a key or other bytes."""
    kind = drawn.below(12)
    if kind < 4:
        return drawn.one_of([F, T])
    if kind < 9:
        return written(drawn.one_of([0, 1, 2, 3, 5, -1, -2, 64, 255, -256, 2 ** 32,
                                     2 ** 63 - 1, -(2 ** 63 - 1)]))
    if kind < 10:
        return drawn.one_of(KEYS[:6] + [absent(1)])
    if kind < 11:
        return drawn.take(drawn.one_of([1, 2, 9]))
    return drawn.take(drawn.one_of([64, 65, 128]))


# What a drawn program is made of beside items: every operation, and at
# times a byte that is none.
PIECES = STEPS + [IF, NOTIF, ELSE, ENDIF] * 3 + [0x62, 0xa6, 0xff]


def drawn_case(drawn):
    """A program that is made an operation at a time. Most of the time the
    next one is one that the model does not refuse where it stands, so
    that programs get far; the rest of the time it is any."""
    height = drawn.one_of([0, 1, 2, 3, 5, 64, 255, 256])
    age = drawn.one_of([0, 1, 2, 3, 5, 64, 255, 256])
    signers = drawn.below(7)
    keys = KEYS[:signers]
    items = given(*[drawn_item(drawn) for _ in range(drawn.below(5))])
    program = b""
    for _ in range(3 + drawn.below(40)):
        candidates = []
        for _ in range(8):
            if drawn.below(3) == 0:
                candidate = push(drawn_item(drawn))
            else:
                candidate = bytes([drawn.one_of(PIECES)])
            candidates.append(candidate)
            if drawn.below(8) == 0:
                break
            # One that leaves the program able to go on.
            if depth_after(program + candidate, items, height, age, keys) is not None:
                break
        program += candidates[-1]
    # Often the stack is brought down to one truth, so that some spend.
    if drawn.below(2) == 0:
        depth = depth_after(program, items, height, age, keys)
        if depth is not None:
            program += bytes([DROP]) * depth + push(T)
    return program, items, height, age, signers


def depth_after(program, items, height, age, keys):
    """The depth of the stack after a program whose operations are all
    taken and that has no part open, or None."""
    try:
        machine = walk(program, items, height, age, keys)
        return None if machine.open else len(machine.stack)
    except Refused:
        return None


DRAWN = 400


def bits(wanted, signers):
    return sum(1 << at for at in range(signers) if KEYS[at] in wanted)


def c_hex(data, indent):
    text = data.hex()
    lines = [text[i:i + 92] for i in range(0, len(text), 92)] or [""]
    return ("\n" + " " * indent).join(f'"{line}"' for line in lines)


def c_case(name, program, items, height, age, signers):
    spends, wanted = run(program, items, height, age, KEYS[:signers])
    numbers = "0x%x, 0x%x, %d, %s, 0x%x" % (
        height, age, signers, "true" if spends else "false", bits(wanted, signers))
    short = '    {"%s", "%s", "%s", %s},' % (name, program.hex(), items.hex(), numbers)
    if len(short) <= 100:
        return short
    return "    {%s,\n     %s,\n     %s,\n     %s}," % (
        '"%s"' % name, c_hex(program, 5), c_hex(items, 5), numbers)


def main():
    for message, custom, expected in keccak.NIST_CSHAKE256:
        assert keccak.cshake256_named(message, len(expected) // 2, custom).hex() == expected
    names = set()
    for name, program, items, height, age, signers, spends in HAND:
        assert name not in names, name
        names.add(name)
        assert run(program, items, height, age, KEYS[:signers])[0] == spends, name

    out = ["""// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of the script language, written by
// vectors.py: do not edit. The model there follows the words of script.h.

#ifndef TEST_SCRIPT_VECTORS_H
#define TEST_SCRIPT_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The public keys of the tests, in the ascending order of their digests,
// and those digests. The table of a case is the first `signers` of the
// keys.
enum : size_t { SCRIPT_TEST_KEYS = %d };

static const char *const script_test_keys[SCRIPT_TEST_KEYS] = {
    %s,
};

static const char *const script_test_named[SCRIPT_TEST_KEYS] = {
    %s,
};

// A program, the items that it is given, the height and the age that it
// may ask for and how many keys signed; whether it spends, and the keys
// that it then asked for among those that signed, a bit for each.
struct script_vector {
    const char *name;
    const char *program;
    const char *given;
    uint32_t height;
    uint32_t age;
    size_t signers;
    bool spends;
    uint32_t wanted;
};

// The cases that were written by hand, each for the answer that it has.
static const struct script_vector script_vectors[] = {""" % (
        len(KEYS), ",\n    ".join(c_hex(key, 4) for key in PUBLIC),
        ",\n    ".join(c_hex(key, 4) for key in KEYS))]
    for name, program, items, height, age, signers, _ in HAND:
        out.append(c_case(name, program, items, height, age, signers))
    out.append("""};

// The cases that were drawn: programs made an operation at a time, mostly
// of operations that are not refused where they stand.
static const struct script_vector script_drawn[] = {""")
    drawn = Drawn(b"FlowCoin script test cases")
    spent = 0
    for at in range(DRAWN):
        program, items, height, age, signers = drawn_case(drawn)
        spent += run(program, items, height, age, KEYS[:signers])[0]
        out.append(c_case("drawn %d" % at, program, items, height, age, signers))
    assert DRAWN // 16 < spent < DRAWN * 7 // 8, spent
    out.append("""};

// The digest of a program, which an output holds: of no bytes, of the
// program of the first key, and of the first 4096 bytes of the pattern.
static const char *const script_digests[] = {
    %s,
    %s,
    %s,
};

#endif""" % tuple(c_hex(keccak.cshake256_named(program, 64, b"FlowCoin script"), 4)
                  for program in (b"", code(KEYS[0], CHECKSIG), pattern(4096))))
    print("\n".join(out))
    print("%d cases by hand; %d of %d drawn cases spend" % (len(HAND), spent, DRAWN),
          file=sys.stderr)


if __name__ == "__main__":
    main()
