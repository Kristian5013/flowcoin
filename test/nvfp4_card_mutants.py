# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of the code of nvfp4 for a graphics card, for mutate.py: the
end of nvfp4.c and of nvfp4.h, changed mechanically, and the program that a
card runs, which is text in strings: each of its instructions taken out,
each of its numbers one more and one less, and its operations put one for
another.

They are caught on a card alone. The tests are told how many cards to find
by FLOWCOIN_CARDS in the environment (see test/check.h), without which a
machine that has none lets every mutant pass. A mutant may leave a card
busy until its run is ended, so few of them are run at a time. The driver
keeps what it has translated in a cache of its own, which
CUDA_CACHE_DISABLE=1 keeps these hundreds of programs out of.

Two of the mutants that pass are defects all the same: a warp that goes on
where the first matrix has no more vectors loads from behind the matrix,
and changes no sum by it. No test asks a card for that, because a load from
where a card has no memory ends the driver for the whole process;
test/nvfp4_faults.c does, run by hand."""

import re

import mutate

# The code is the same for every processor.
STAGES = [mutate.RELEASE, mutate.SANITIZERS]
SUITES = "nvfp4"
PATH = "nvfp4.c"
BEGIN = "// The product on a card."

# One name put for another of its kind.
NAMES = {
    "NVFP4_CARD_ELEMENTS": ["NVFP4_CARD_SCALES"],
    "NVFP4_CARD_SCALES": ["NVFP4_CARD_ELEMENTS"],
    "NVFP4_CARD_RECORD": ["NVFP4_CARD_RECORDS"],
    "NVFP4_CARD_RECORDS": ["NVFP4_CARD_RECORD"],
    "NVFP4_CARD_VECTORS": ["NVFP4_CARD_SCALES"],
    "NVFP4_CARD_TILE_A": ["NVFP4_CARD_TILE_B"],
    "NVFP4_CARD_TILE_B": ["NVFP4_CARD_TILE_A"],
    "NVFP4_CARD_BLOCK": ["NVFP4_CARD_TILE_B"],
    "NVFP4_CARD_THREADS": ["NVFP4_CARD_VECTORS"],
    "NVFP4_GROUP": ["NVFP4_BLOCK"],
    "NVFP4_BLOCK": ["NVFP4_GROUP"],
    "NVFP4_CARD_STORE_SUM": ["NVFP4_CARD_STORE_FLOAT"],
    "NVFP4_CARD_STORE_FLOAT": ["NVFP4_CARD_STORE_SUM"],
    "nvfp4_card_elements": ["nvfp4_card_scales"],
    "nvfp4_card_scales": ["nvfp4_card_elements"],
    "nvfp4_elements_bytes": ["nvfp4_scales_bytes"],
    "nvfp4_scales_bytes": ["nvfp4_elements_bytes"],
    "elements": ["scales"],
    "scales": ["elements"],
    "a": ["b"],
    "b": ["a"],
    "i": ["j"],
    "j": ["i"],
    "r": ["i"],
    "rows": ["length"],
    "length": ["rows"],
    "row": ["group"],
    "group": ["row"],
    "groups": ["count"],
    "count": ["groups"],
    "first": ["some"],
    "some": ["first"],
    "down": ["across"],
    "across": ["down"],
    "word": ["v"],
    "true": ["false"],
    "false": ["true"],
}

EITHER = "where the two are equal, either of them is the result"
NO_BIT_SHARED = "the two have no bit in common"
SAME_LENGTH = "the assertion before it says that the vectors of the two matrices have one length"
PORTIONS = "the records pass through the stack in portions of another size, the same records"
NO_RECORDS = ("a last portion without records, for which card_write() and card_read() do "
              "nothing but say whether the card is good, as the function asks next")
BLOCKS = ("card_run() refuses more blocks than CARD_BLOCKS as well, and the product of the "
          "two numbers does not overflow on the way to it: the sums fit their memory")

EQUIVALENT = [
    ("NVFP4_CARD_RECORDS = 16,", "16 -> 17", PORTIONS),
    ("NVFP4_CARD_RECORDS = 16,", "16 -> 15", PORTIONS),
    ("for (size_t first = 0; first < count; first += NVFP4_CARD_RECORDS) {", "< -> <=",
     NO_RECORDS),
    ("const size_t some = count - first < NVFP4_CARD_RECORDS ? count - first", "< -> <=",
     EITHER),
    ("assert(to->memory.bytes >= nvfp4_card_bytes(matrix->rows, matrix->length));", "removed",
     "card_part() refuses the same memory, where the last records are written"),
    ("assert(a->memory.bytes >= nvfp4_card_bytes(a->rows, a->length));", "a -> b #3",
     SAME_LENGTH),
    ("assert(b->memory.bytes >= nvfp4_card_bytes(b->rows, b->length));", "b -> a #3",
     SAME_LENGTH),
    ("a->length / NVFP4_GROUP,", "a -> b", SAME_LENGTH),
    ("assert(down <= CARD_BLOCKS / across);", "/ -> *", BLOCKS),
    ("assert(down <= CARD_BLOCKS / across);", "removed", BLOCKS),
]

mutate.mechanical(PATH, STAGES, SUITES, NAMES, EQUIVALENT, begin=BEGIN)
mutate.mechanical("nvfp4.h", STAGES, SUITES, {}, [],
                  begin="// The same products on a graphics card")

# The program. A statement of it is a line of the source, between quotes;
# the instruction of the tensor cores takes several lines, and its operands
# are changed further down.
PROGRAM = mutate.Region(PATH, "// The instruction of the tensor cores",
                        "#pragma GCC diagnostic pop")
PROGRAM_AT = mutate.source(PATH).index(PROGRAM.begin)
STATEMENT = re.compile(r'^( *)"([a-z@][^\n]*;)\\n"(,?) *\\?\n', re.M)
NUMBER = re.compile(r"(?<![\w.%])(0x[0-9a-f]+|\d+)(?![\w.])")

# An operation, and those that are put for it.
OPERATIONS = [
    ("add.rm.f32", ["add.rn.f32", "add.rp.f32"]),
    ("add.rp.f32", ["add.rn.f32", "add.rm.f32"]),
    ("add.u32", ["sub.u32"]),
    ("add.u64", ["sub.u64"]),
    ("add.s64", ["sub.s64"]),
    ("sub.u32", ["add.u32"]),
    ("sub.s32", ["add.s32"]),
    ("sub.u64", ["add.u64"]),
    ("shl.b32", ["shr.u32"]),
    ("shl.b64", ["shr.u64"]),
    ("shr.u32", ["shl.b32", "shr.s32"]),
    ("shr.u64", ["shl.b64", "shr.s64"]),
    ("shr.s32", ["shr.u32"]),
    ("shr.s64", ["shr.u64"]),
    ("and.b32", ["or.b32"]),
    ("and.b64", ["or.b64"]),
    ("or.b32", ["and.b32", "xor.b32"]),
    ("xor.b32", ["or.b32"]),
    ("xor.b64", ["or.b64"]),
    ("and.pred", ["or.pred"]),
    ("or.pred", ["and.pred"]),
    ("setp.lt.", ["setp.le."]),
    ("setp.ge.", ["setp.gt."]),
    ("setp.gt.", ["setp.ge."]),
    ("setp.ne.", ["setp.eq."]),
    ("setp.eq.", ["setp.ne."]),
    ("setp.neu.", ["setp.equ.", "setp.ne."]),
    ("div.u32", ["rem.u32"]),
    ("rem.u32", ["div.u32"]),
    ("mul.lo.u64", ["mul.hi.u64"]),
    ("mad.lo.u64", ["mad.hi.u64"]),
    ("cvt.s64.s32", ["cvt.u64.u32"]),
    ("cvt.u64.u32", ["cvt.s64.s32"]),
    ("clz.b64", ["popc.b64"]),
    ("vote.sync.any.", ["vote.sync.all."]),
    ("@%p ", ["@!%p "]),
    ("@%any ", ["@!%any "]),
    ("ld.global.v2.b32 {%b0_0, %b0_1}", ["ld.global.v2.b32 {%b0_1, %b0_0}"]),
    ("ld.global.v2.b32 {%a0_0, %a0_2}", ["ld.global.v2.b32 {%a0_2, %a0_0}"]),
    ("ld.global.v2.b32 {%a1_1, %a1_3}", ["ld.global.v2.b32 {%a1_3, %a1_1}"]),
    ("selp.b32 %h, 0x800000, 0, %p", ["selp.b32 %h, 0, 0x800000, %p"]),
    ("selp.u32 %up, 1, 0, %p2", ["selp.u32 %up, 0, 1, %p2"]),
    ("selp.u32 %bits, 0, %bits, %p2", ["selp.u32 %bits, %bits, 0, %p2"]),
    # One register for another of its kind.
    ("%rows_a;", ["%rows_b;"]),
    ("%rows_b;", ["%rows_a;"]),
    ("%tile_a;", ["%tile_b;"]),
    ("%tile_b;", ["%tile_a;"]),
    ("[%at_a", ["[%at_b"]),
    ("[%at_b", ["[%at_a"]),
    ("[%at_sa", ["[%at_sb"]),
    ("[%at_sb", ["[%at_sa"]),
    ("[p_a]", ["[p_b]"]),
    ("[p_b]", ["[p_a]"]),
    ("[p_rows_a]", ["[p_rows_b]"]),
    ("[p_rows_b]", ["[p_rows_a]"]),
    ("%vector;", ["%quarter;"]),
    ("%quarter, 1;", ["%vector, 1;"]),
    ("%lane, 3;", ["%warp, 3;"]),
    ("%half, 6;", ["%quarter, 6;"]),
]


# The mutants of the program that are expected to pass: a statement, what
# is done to it as the name of the mutant has it in brackets, and why that
# makes no difference. Where the program has the statement more than once
# and the reason is for one of them, a fourth member says for which.
SMALL = "the number is a place in a block or in a record, or a bit: far below 2^31"
TILE = ("the number of a tile is below 2^31 unless a matrix has 2^35 vectors, a terabyte of "
        "a card and more")
ALL_PLACES = ("a shift by as many places as the register has leaves the sign in every bit, "
              "as the shift by one place fewer does")
NUMBERS = "the two differ where a sum is no number, and every float of a thread is one"
MASK = ("the cards that were tried count the votes of all threads of a warp whatever the "
        "mask says: test_card_single() has each thread vote alone")
BEHIND = ("no sum changes while the card has memory behind the first matrix, which the "
          "warp then loads from; test/nvfp4_faults.c puts the matrix where the memory ends")
FOR_NOTHING = ("the warp then works on a record that the second matrix has, and stores "
               "none of its sums: the branch saves that work, and no more")
SAME_SCALES = ("the second number names the threads of each four that the scales are taken "
               "from, and all four load them")

PROGRAM_EQUIVALENT = [
    # Numbers without a sign.
    ("shr.u32 %warp, %t32, 5;", "shr.u32 -> shr.s32", SMALL),
    ("shr.u32 %vector, %lane, 2;", "shr.u32 -> shr.s32", SMALL),
    ("shr.u32 %t32, %warp, 1;", "shr.u32 -> shr.s32", SMALL),
    ("cvt.u64.u32 %u64, %t32;", "cvt.u64.u32 -> cvt.s64.s32", SMALL, 2),
    ("cvt.u64.u32 %u64, %t32;", "cvt.u64.u32 -> cvt.s64.s32", SMALL, 3),
    ("cvt.u64.u32 %u64, %t32;", "cvt.u64.u32 -> cvt.s64.s32", SMALL, 4),
    ("cvt.u64.u32 %t64, %t32;", "cvt.u64.u32 -> cvt.s64.s32", SMALL),
    ("cvt.u64.u32 %t64, %vector;", "cvt.u64.u32 -> cvt.s64.s32", SMALL),
    ("cvt.u64.u32 %u64, %up;", "cvt.u64.u32 -> cvt.s64.s32", SMALL),
    ("cvt.u64.u32 %row, %tile_a;", "cvt.u64.u32 -> cvt.s64.s32", TILE),
    ("cvt.u64.u32 %column, %tile_b;", "cvt.u64.u32 -> cvt.s64.s32", TILE),
    ("cvt.u64.u32 %u64, %tile_a;", "cvt.u64.u32 -> cvt.s64.s32", TILE),
    ("shr.u32 %t32, %tile_b, 1;", "shr.u32 -> shr.s32", TILE),
    ("cvt.u64.u32 %u64, %t32;", "cvt.u64.u32 -> cvt.s64.s32",
     "half of a number of 32 bits is below 2^31", 1),
    # A warp without sums to store.
    ("setp.ge.u64 %p, %row, %rows_a;", "setp.ge. -> setp.gt.", BEHIND),
    ("@%p bra L_end;", "removed", BEHIND, 1),
    ("setp.ge.u64 %p, %column, %rows_b;", "removed", FOR_NOTHING),
    ("setp.ge.u64 %p, %column, %rows_b;", "setp.ge. -> setp.gt.", FOR_NOTHING),
    ("@%p bra L_end;", "removed", FOR_NOTHING, 2),
    # Whether a sum is exact.
    ('add.rm.f32 %low, %f" #i #j "_" #r ", %d" #r ";', "removed",
     "%low is then read and never written. On the cards that were tried it is equal to no "
     "sum rounded up, so every instruction goes to the integers: the same sums, in up to "
     "twice the time"),
    ("setp.neu.f32 %inexact, %low, %g0;", "setp.neu. -> setp.ne.", NUMBERS),
    ("setp.neu.f32 %p, %low, %g1;", "setp.neu. -> setp.ne.", NUMBERS),
    ("setp.neu.f32 %p, %low, %g2;", "setp.neu. -> setp.ne.", NUMBERS),
    ("setp.neu.f32 %p, %low, %g3;", "setp.neu. -> setp.ne.", NUMBERS),
    ("vote.sync.any.pred %any, %inexact, 0xffffffff;", "0xffffffff -> 0x100000000", MASK),
    ("vote.sync.any.pred %any, %inexact, 0xffffffff;", "0xffffffff -> 0xfffffffe", MASK),
    # The integer of a float.
    ("shr.u32 %e, %w, 23;", "shr.u32 -> shr.s32",
     "the statement after it keeps the lowest eight bits, which are the same"),
    ("or.b32 %m, %m, %h;", "or.b32 -> xor.b32", NO_BIT_SHARED),
    ("shr.s32 %s, %w, 31;", "31 -> 32", ALL_PLACES),
    ("cvt.s64.s32 %v, %m;", "cvt.s64.s32 -> cvt.u64.u32",
     "the 38 places up push out every bit that differs"),
    # The float of a sum.
    ("shr.s64 %sign, %v, 63;", "63 -> 64", ALL_PLACES),
    ("shr.s64 %sign, %v, 63;", "63 -> 62",
     "a sum is below 2^62 either way, so its bit 62 is its sign as well"),
    ("and.b64 %dropped, %u64, 0xffffffffff;", "0xffffffffff -> 0xfffffffffe",
     "the bit that is then left out is zero: a sum has fewer than 63 bits, and is moved up "
     "by two places at least"),
    ("or.b32 %bits, %bits, %t32;", "or.b32 -> xor.b32", NO_BIT_SHARED),
]
program_met = set()


def program_line(at):
    return mutate.source(PATH).count("\n", 0, PROGRAM_AT + at) + 1


def program_change(start, end, new):
    return PROGRAM.all(lambda text: text[:start] + new + text[end:])


def program_reason(statement, what, nth):
    for index, (text, change, reason, *which) in enumerate(PROGRAM_EQUIVALENT):
        if text == statement and change == what and which in ([], [nth]):
            program_met.add(index)
            return reason
    return None


def program_add(at, statement, nth, what, start, end, new):
    mutate.add("%d: %s  [%s]" % (program_line(at), statement[:58], what), PATH,
               program_change(start, end, new), STAGES, SUITES,
               program_reason(statement, what, nth))


statements_met = {}
for match in STATEMENT.finditer(PROGRAM.text):
    statement = match.group(2)
    nth = statements_met[statement] = statements_met.get(statement, 0) + 1
    # Where a comma follows, the string is an argument of a macro, which
    # stays one without the statement.
    empty = match.group(1) + '"",\n' if match.group(3) else ""
    program_add(match.start(), statement, nth, "removed", match.start(), match.end(), empty)
    for number in NUMBER.finditer(statement):
        value = int(number.group(1), 0)
        for other in (value + 1, value - 1):
            if other < 0:
                continue
            new = hex(other) if number.group(1).startswith("0x") else str(other)
            program_add(match.start(), statement, nth, "%s -> %s" % (number.group(1), new),
                        match.start(2) + number.start(), match.start(2) + number.end(), new)
    for old, others in OPERATIONS:
        at = statement.find(old)
        if at >= 0:
            for other in others:
                program_add(match.start(), statement, nth,
                            "%s -> %s" % (old.strip(), other.strip()),
                            match.start(2) + at, match.start(2) + at + len(old), other)
assert len(program_met) == len(PROGRAM_EQUIVALENT), [
    PROGRAM_EQUIVALENT[index][:2] for index in range(len(PROGRAM_EQUIVALENT))
    if index not in program_met]


def add(name, change, equivalent=None):
    mutate.add("program: " + name, PATH, change, STAGES, SUITES, equivalent)


# The operands of the instruction of the tensor cores, and what the
# statements above do not reach.
add("the scales of the two matrices changed over",
    PROGRAM.sub('"%sa" #i ", {0, 0}, %sb" #j ", {0, 0};\\n"',
                '"%sb" #j ", {0, 0}, %sa" #i ", {0, 0};\\n"'))
for place in (0, 1):
    for numbers, reason in (("{1, 0}", None), ("{0, 1}", SAME_SCALES)):
        operands = ["{0, 0}", "{0, 0}"]
        operands[place] = numbers
        add("the scales of matrix %d under %s" % (place, numbers),
            PROGRAM.sub('"%sa" #i ", {0, 0}, %sb" #j ", {0, 0};\\n"',
                        '"%%sa" #i ", %s, %%sb" #j ", %s;\\n"' % tuple(operands)), reason)
add("the results in another order",
    PROGRAM.sub('"{%d0, %d1, %d2, %d3}, {%a"', '"{%d1, %d0, %d2, %d3}, {%a"'))
add("the results of the two halves changed over",
    PROGRAM.sub('"{%d0, %d1, %d2, %d3}, {%a"', '"{%d2, %d3, %d0, %d1}, {%a"'))
add("the words of the sixteen vectors in another order",
    PROGRAM.sub('#i "_0, %a" #i "_1, %a" #i "_2, %a" #i "_3}, "',
                '#i "_1, %a" #i "_0, %a" #i "_2, %a" #i "_3}, "'))
add("the words of the eight vectors in another order",
    PROGRAM.sub('"{%b" #j "_0, %b" #j "_1}, {%zero', '"{%b" #j "_1, %b" #j "_0}, {%zero'))
add("the instruction adds to its last results",
    PROGRAM.sub("{%zero, %zero, %zero, %zero}, ", "{%d0, %d1, %d2, %d3}, "))
for result in range(4):
    add("float %d of a pair is that of another result" % result,
        PROGRAM.sub('"mov.f32 %%f" #i #j "_%d, %%g%d;\\n"' % (result, result),
                    '"mov.f32 %%f" #i #j "_%d, %%g%d;\\n"' % (result, result ^ 1)))
add("the floats are kept for half of an instruction's pairs",
    PROGRAM.sub("    NVFP4_CARD_KEEP(i, j, 2)                                             "
                "                     \\\n    NVFP4_CARD_KEEP(i, j, 3)                    "
                "                                              \\\n", ""))
add("an entry of another name",
    PROGRAM.sub('NVFP4_CARD_ENTRY("nvfp4_sums", "", "", NVFP4_CARD_STORE_SUM)',
                'NVFP4_CARD_ENTRY("nvfp4_sum", "", "", NVFP4_CARD_STORE_SUM)'))
add("a parameter fewer", PROGRAM.sub('".param .u64 p_across" parameter ")\\n"',
                                    '"" parameter ")\\n"'))
add("for another generation of cards",
    PROGRAM.sub('".target sm_120a\\n"', '".target sm_100a\\n"'))
