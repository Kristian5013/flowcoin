# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the script language for mutate.py: script.c, changed
mechanically, and the numbers in script.h."""

import re

import mutate

STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC]
SUITES = "script"

# One name put for another of its kind.
NAMES = {
    "SCRIPT_IF": ["SCRIPT_NOTIF", "SCRIPT_ELSE"],
    "SCRIPT_NOTIF": ["SCRIPT_IF", "SCRIPT_ENDIF"],
    "SCRIPT_ELSE": ["SCRIPT_IF", "SCRIPT_ENDIF"],
    "SCRIPT_ENDIF": ["SCRIPT_ELSE"],
    "SCRIPT_EQUAL": ["SCRIPT_EQUALVERIFY"],
    "SCRIPT_CHECKSIG": ["SCRIPT_CHECKSIGVERIFY"],
    "SCRIPT_CHECKMULTISIG": ["SCRIPT_CHECKMULTISIGVERIFY"],
    "SCRIPT_1NEGATE": ["SCRIPT_1"],
    "SCRIPT_1": ["SCRIPT_16", "SCRIPT_1NEGATE"],
    "SCRIPT_16": ["SCRIPT_1"],
    "SCRIPT_PUSHDATA1": ["SCRIPT_1NEGATE"],
    "SCRIPT_DIRECT_MAX": ["SCRIPT_ITEM_MAX"],
    "SCRIPT_ITEM_MAX": ["SCRIPT_STACK_MAX", "SCRIPT_DIRECT_MAX"],
    "SCRIPT_STACK_MAX": ["SCRIPT_ITEM_MAX"],
    "SCRIPT_PROGRAM_MAX": ["SCRIPT_ITEM_MAX"],
    "SCRIPT_NESTED_MAX": ["SCRIPT_STACK_MAX"],
    "SCRIPT_NUMBER_MAX": ["SCRIPT_NESTED_MAX"],
    "a": ["b"],
    "b": ["a", "c"],
    "c": ["b"],
    "low": ["high"],
    "high": ["low"],
    "top": ["under"],
    "under": ["top"],
    "open": ["idle"],
    "idle": ["open"],
    "depth": ["aside"],
    "aside": ["depth"],
    "program_len": ["given_len"],
    "given_len": ["program_len"],
    "height": ["age"],
    "age": ["height"],
    "found": ["wanted"],
    "script_copy": ["script_raise"],
    "script_raise": ["script_copy"],
    "ckd_add": ["ckd_sub"],
    "ckd_sub": ["ckd_add"],
}

# The mutants that are expected to pass, with the reason for each.
LARGER = "a larger array"
ANY_PLACE = ("any place from the lower one up to the upper divides the keys that are left: "
             "the key is found in more steps")
ZERO = "differs for zero alone, which is its own negative"
EITHER = "differs where the two are the same number, and then either is the result"
EQUIVALENT = [
    ("uint8_t order[SCRIPT_STACK_MAX];", "SCRIPT_STACK_MAX -> SCRIPT_ITEM_MAX", LARGER),
    ("uint8_t len[SCRIPT_STACK_MAX];", "SCRIPT_STACK_MAX -> SCRIPT_ITEM_MAX", LARGER),
    ("uint8_t bytes[SCRIPT_STACK_MAX][SCRIPT_ITEM_MAX];", "SCRIPT_STACK_MAX -> SCRIPT_ITEM_MAX",
     LARGER),
    ("const size_t middle = low + (high - low) / 2;", "2 -> 3", ANY_PLACE),
    ("const size_t middle = low + (high - low) / 2;", "low -> high #2", ANY_PLACE),
    ("const size_t middle = low + (high - low) / 2;", "high -> low", ANY_PLACE),
    ("uint32_t turned = 0;", "0 -> 1",
     "the lowest bit is that of no part: the first that is open has the bit above it"),
    ("uint8_t bytes[SCRIPT_NUMBER_MAX];", "SCRIPT_NUMBER_MAX -> SCRIPT_NESTED_MAX", LARGER),
    ("memcmp(stack->bytes[top], stack->bytes[under], stack->len[top]) == 0;", "top -> under #2",
     "the bytes are compared only where the two lengths are the same"),
    ("uint64_t size = number < 0 ? -(uint64_t)number : (uint64_t)number;", "0 -> 1", ZERO),
    ("uint64_t size = number < 0 ? -(uint64_t)number : (uint64_t)number;", "< -> <=", ZERO),
    ("script_push_number(stack, a < 0 ? -a : a);", "0 -> 1", ZERO),
    ("script_push_number(stack, a < 0 ? -a : a);", "< -> <=", ZERO),
    ("return script_push_number(stack, a < b ? a : b);", "< -> <=", EITHER),
    ("return script_push_number(stack, a > b ? a : b);", "> -> >=", EITHER),
    ("if (len > program_len - at) {", "> -> >=",
     "refuses an item that is written out at the very end of a program, which no program that "
     "spends has: it would be what the program leaves, and the truth is not written out but "
     "has an operation of its own"),
    ("if (!script_pop_number(stack, &keys) || (uint64_t)keys >= stack->depth) {", ">= -> >",
     "with as many keys as there are items, the number that is wanted is not there, and to "
     "take it is refused"),
]

mutate.mechanical("chain/script.c", STAGES, SUITES, NAMES, EQUIVALENT)

# The numbers of the interface: the limits, and the number of every
# operation.
HEADER = mutate.Region("chain/script.h")
for name, value in (("SCRIPT_PROGRAM_MAX", 4096), ("SCRIPT_ITEM_MAX", 128),
                    ("SCRIPT_DIRECT_MAX", 75), ("SCRIPT_STACK_MAX", 64),
                    ("SCRIPT_NESTED_MAX", 16), ("SCRIPT_NUMBER_MAX", 8), ("SCRIPT_KEY_BYTES", 169),
                    ("SCRIPT_DIGEST_BYTES", 64), ("SCRIPT_DIGEST_EVERY", 64)):
    for other in (value + 1, value - 1):
        mutate.add("script.h: %s = %d" % (name, other), "chain/script.h",
                   HEADER.sub("%s = %d," % (name, value), "%s = %d," % (name, other)), STAGES,
                   SUITES)
OPERATIONS = re.findall(r"^    (SCRIPT_\w+) = (0x[0-9a-f]{2}),$", HEADER.text, re.M)
assert len(OPERATIONS) == 62, len(OPERATIONS)
for name, value in OPERATIONS:
    for other in (int(value, 16) + 1, int(value, 16) - 1):
        if other < 0:
            continue
        mutate.add("script.h: %s = 0x%02x" % (name, other), "chain/script.h",
                   HEADER.sub("%s = %s," % (name, value), "%s = 0x%02x," % (name, other)),
                   STAGES, SUITES)
