# Copyright (c) 2026 Kristian Pilatovich
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://opensource.org/license/mit.

"""The mutants of SQIsign's fields for mutate.py: fp.c and fp2.c, changed
mechanically, the numbers in fp.h and fp2.h, and the assembly of
fp_x86_64.c, changed instruction by instruction."""

import mutate

# The Nehalem has neither BMI2 nor ADX, and the Haswell has BMI2 and AVX2
# without ADX: there a mutant is caught that runs the product for ADX
# without asking, or on asking for another feature.
HASWELL = ("release", "-hsw")
STAGES = [mutate.RELEASE, mutate.SANITIZERS, mutate.GENERIC, mutate.NEHALEM, HASWELL]
SUITES = "sqisign_field"

# One name put for another of its kind.
NAMES = {
    "FP_LIMBS": ["FP_HIGH"],
    "FP_HIGH": ["FP_LIMBS"],
    "FP_WIDE": ["FP_LIMBS"],
    "FP_FOLD": ["FP_TOP"],
    "FP_TOP": ["FP_FOLD"],
    "FP_BYTES": ["FP2_BYTES"],
    "fp_add": ["fp_sub"],
    "fp_sub": ["fp_add"],
    "fp_mul": ["fp_add"],
    "fp_sqr": ["fp_neg"],
    "fp_equal": ["fp_is_zero"],
    "fp_add_portable": ["fp_sub_portable"],
    "fp_sub_portable": ["fp_add_portable"],
    "fp_mul_portable": ["fp_add_portable"],
    "fp_mul_x86_64": ["fp_add"],
    "CPU_ADX": ["CPU_AVX2"],
    "carry": ["borrow", "over"],
    "borrow": ["carry"],
    "over": ["carry"],
    "re": ["im"],
    "im": ["re"],
    "a": ["b"],
    "b": ["a"],
    "one": ["other"],
    "other": ["one"],
    "sum": ["difference"],
    "difference": ["sum"],
    "sum_a": ["sum_b"],
    "sum_b": ["sum_a"],
    "load64_le": ["load32_le"],
    "store64_le": ["store64_be"],
    "store32_le": ["store32_be"],
}

# The mutants that are expected to pass, with the reason for each.
BORROW = "a difference below zero has every bit from the 64th on set"
LAST = ("the last limb has none above it: the turn that is added multiplies nothing and writes "
        "the zero that is there")
PORTABLE = "the portable code is run in place of the other, and returns the same numbers"
EQUIVALENT = [
    ("FP_WIDE = 2 * FP_LIMBS,", "2 -> 3",
     "a larger array, of which the limbs that are added hold zero"),
    ("typedef unsigned _BitInt(128) fp_wide;", "128 -> 129",
     "a wider number, where no sum reaches the bit that it adds"),
    ("borrow = (uint64_t)(difference >> 64) & 1;", "64 -> 65", BORROW),
    ("borrow = (uint64_t)(left >> 64) & 1;", "64 -> 65", BORROW),
    ("struct fp ones[10];", "10 -> 11", "a larger array"),
    ("for (size_t i = 0; i < FP_HIGH; i++) {", "FP_HIGH -> FP_LIMBS", LAST, "fp_sqr"),
    ("for (size_t i = 0; i < FP_HIGH; i++) {", "< -> <=", LAST, "fp_sqr"),
    ("half->limb[i] = (a->limb[i] >> 1) + (a->limb[i + 1] << 63);", "+ -> - #1",
     "what comes in is the highest bit of the limb, over a number below it: to take 2^63 from "
     "that is to add it, in 64 bits"),
    ("for (size_t i = 0; i < FP_WIDE; i++) {", "0 -> 1",
     "the lowest limb holds no product of two different limbs, and twice nothing is nothing"),
    # The code that a call goes to: either returns the same numbers, which
    # parts.c compares.
    ("if (cpu_features() & CPU_ADX) {", "if (false)", PORTABLE),
]

mutate.mechanical("sqisign/field/fp.c", STAGES, SUITES, NAMES, EQUIVALENT)
mutate.mechanical("sqisign/field/fp2.c", STAGES, SUITES, NAMES, [])

# The numbers of the interface.
for header, numbers in (("sqisign/field/fp.h", (("FP_LIMBS", "11"), ("FP_BYTES", "84"))),
                        ("sqisign/field/fp2.h", (("FP2_INV_MANY", "4"),))):
    HEADER = mutate.Region(header)
    for name, value in numbers:
        for other in (int(value) + 1, int(value) - 1):
            mutate.add("%s: %s = %d" % (header.split("/")[-1], name, other), header,
                       HEADER.sub("%s = %s," % (name, value), "%s = %d," % (name, other)),
                       STAGES, SUITES)

# The assembly for x86-64, which the mechanical mutants leave as it is: it
# is text to the compiler. An instruction is changed or taken out where a
# macro has it, which is in every limb, column or row that the macro
# writes.
FILE = "sqisign/field/fp_x86_64.c"
BELOW = mutate.Region(FILE, "#define FP_X86_64_ONE(i, at, add)", "    FP_X86_64_KEPT(10, at)\n")
LIMB = mutate.Region(FILE, "#define FP_X86_64_LIMB(i, operation)", "    FP_X86_64_LIMB(10, next)")
ADD = mutate.Region(FILE, "void fp_add(struct fp *", '"ret");')
SUB = mutate.Region(FILE, "#define FP_X86_64_BACK(i)", '"ret");')
FIRST = mutate.Region(FILE, "#define FP_X86_64_FIRST(j, low, high, carried)",
                      '"movq " low ", 8*" #j "(%rsp)\\n\\t"')
COLUMN = mutate.Region(FILE, "#define FP_X86_64_COLUMN(j, i, low, high, carried)",
                       '"movq " low ", 8*(" #i "+" #j ")(%rsp)\\n\\t"')
ROW = mutate.Region(FILE, "#define FP_X86_64_ROW(i)", '"movq %r9, 8*(" #i "+11)(%rsp)\\n\\t"')
FOLDED = mutate.Region(FILE, "#define FP_X86_64_FOLDED(j, low, high, carried)",
                       '"movq " low ", 8*(10+" #j ")(%rsp)\\n\\t"')
MUL = mutate.Region(FILE, "void fp_mul_x86_64(struct fp *", '"ret");')


def assembly(name, change):
    mutate.add("fp_x86_64.c: " + name, FILE, change, STAGES, SUITES)


# What takes the prime from a number.
assembly("p is taken from one less",
         BELOW.sub('FP_X86_64_ONE(0, at, "addq $1")', 'FP_X86_64_ONE(0, at, "addq $0")'))
assembly("a carry of the one is lost",
         BELOW.sub('FP_X86_64_ONE(5, at, "adcq $0")', 'FP_X86_64_ONE(5, at, "addq $0")'))
assembly("the carry into the highest limb is lost",
         BELOW.sub('"adcq $0, %rax\\n\\t"', '"addq $0, %rax\\n\\t"'))
assembly("FP_FOLD and one is taken from the highest limb",
         BELOW.sub('"movl $0x11000000, %ecx\\n\\t"', '"movl $0x11000001, %ecx\\n\\t"'))
assembly("FP_FOLD less one is taken from the highest limb",
         BELOW.sub('"movl $0x11000000, %ecx\\n\\t"', '"movl $0x10ffffff, %ecx\\n\\t"'))
assembly("FP_FOLD is added to the highest limb",
         BELOW.sub('"subq %rcx, %rax\\n\\t"', '"addq %rcx, %rax\\n\\t"'))
assembly("the number is kept where it is p or more", BELOW.sub('"cmovnzq "', '"cmovzq "'))
assembly("the number is kept wherever it is", BELOW.sub('"cmovnzq "', '"movq "'))
assembly("the number is never kept",
         BELOW.drop('"cmovnzq " at "+8*" #i "(%rsp), %rax\\n\\t"'))
assembly("the highest limb is never kept", BELOW.drop("FP_X86_64_KEPT(10, at)"))
assembly("the lowest limb is never kept", BELOW.drop("FP_X86_64_KEPT(0, at)"))
# The sum and the difference.
assembly("a limb of the second operand for one of the first",
         LIMB.sub('"movq 8*" #i "(%rsi), %rax\\n\\t"', '"movq 8*" #i "(%rdx), %rax\\n\\t"'))
assembly("a sum without its carries",
         ADD.sub('FP_X86_64_LIMBS("addq", "adcq")', 'FP_X86_64_LIMBS("addq", "addq")'))
assembly("a difference for a sum",
         ADD.sub('FP_X86_64_LIMBS("addq", "adcq")', 'FP_X86_64_LIMBS("subq", "sbbq")'))
assembly("a difference without its borrows",
         SUB.sub('FP_X86_64_LIMBS("subq", "sbbq")', 'FP_X86_64_LIMBS("subq", "subq")'))
assembly("a difference below zero stays", SUB.sub('"andq $1, %r8\\n\\t"', '"andq $0, %r8\\n\\t"'))
assembly("one is taken from every difference",
         SUB.sub('"andq $1, %r8\\n\\t"', '"movq $1, %r8\\n\\t"'))
assembly("the borrow of the one is lost",
         SUB.sub('"sbbq $0, %rax\\n\\t"', '"subq $0, %rax\\n\\t"', 0, 2))
assembly("the highest limb of a difference without the borrow",
         SUB.sub('"sbbq $0, %rax\\n\\t"', '"subq $0, %rax\\n\\t"', 1, 2))
assembly("FP_FOLD and one comes back",
         SUB.sub('"andl $0x11000000, %ecx\\n\\t"', '"andl $0x11000001, %ecx\\n\\t"'))
assembly("FP_FOLD is taken once more",
         SUB.sub('"addq %rcx, %rax\\n\\t"', '"subq %rcx, %rax\\n\\t"'))
# The product.
assembly("the first row without a carry", FIRST.sub('"adcq " carried', '"addq " carried'))
assembly("the first row loses its last carry", MUL.drop('"adcq $0, %r9\\n\\t"'))
assembly("the two carries of a row are one", COLUMN.sub('"adcxq " carried', '"adoxq " carried'))
assembly("a row forgets the rows before it",
         COLUMN.drop('"adoxq 8*(" #i "+" #j ")(%rsp), " low "\\n\\t"'))
assembly("a row loses the carry of its products", ROW.drop('"adcxq %rax, %r9\\n\\t"'))
assembly("a row loses the carry of its sums", ROW.drop('"adoxq %rax, %r9\\n\\t"'))
assembly("a row with the limb of b before its own",
         ROW.sub('"movq 8*" #i "(%rcx), %rdx\\n\\t"', '"movq 8*(" #i "-1)(%rcx), %rdx\\n\\t"'))
assembly("a row short of a column", ROW.drop('FP_X86_64_COLUMN(10, i, "%r8", "%r9", "%r11")'))
assembly("the last row is left out", MUL.drop("FP_X86_64_ROW(10)"))
assembly("FP_FOLD and one is folded",
         MUL.sub('"movl $0x11000000, %edx\\n\\t"', '"movl $0x11000001, %edx\\n\\t"'))
assembly("the folding forgets what stands above",
         FOLDED.drop('"adoxq 8*(10+" #j ")(%rsp), " low "\\n\\t"'))
assembly("the folding with one carry", FOLDED.sub('"adcxq " carried', '"adoxq " carried'))
assembly("the folding short of a limb", MUL.drop('FP_X86_64_FOLDED(9, "%r10", "%r11", "%r9")'))
assembly("the folding loses the carry of its products", MUL.drop('"adcxq %rax, %r11\\n\\t"'))
assembly("the folding forgets the limb under the highest",
         MUL.drop('"adoxq 160(%rsp), %r11\\n\\t"'))
assembly("the highest limb is what a register held", MUL.drop('"movq 168(%rsp), %r8\\n\\t"'))
assembly("the eleventh limb is not folded", MUL.drop('"addq %rax, %r11\\n\\t"'))
assembly("the tenth limb is folded twice",
         MUL.sub('"mulxq 80(%rsp), %rax, %rdx\\n\\t"', '"mulxq 72(%rsp), %rax, %rdx\\n\\t"'))
assembly("the eleventh limb loses its carry",
         MUL.sub('"adcq %rdx, %r8\\n\\t"', '"addq %rdx, %r8\\n\\t"'))
assembly("a frame that is given back larger than it was taken",
         MUL.sub('"subq $176, %rsp\\n\\t"', '"subq $168, %rsp\\n\\t"'))
mutate.add("fp.c: a square of the other operand", "sqisign/field/fp.c",
           mutate.Region("sqisign/field/fp.c").sub("fp_mul_x86_64(square, a, a);",
                                                   "fp_mul_x86_64(square, a, square);"),
           STAGES, SUITES)
