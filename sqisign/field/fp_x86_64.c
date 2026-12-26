// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field/fp.h"

// The sum, the difference and the product of numbers of the field in the
// assembly language of x86-64. They return the numbers of the portable
// code in fp.c.
//
// The sum and the difference are made of instructions that every
// processor of x86-64 has, so in a build for it they are fp_add() and
// fp_sub() themselves, and nothing chooses when the program runs. In C
// the two take more than twice the time: the compiler does not keep a
// carry in the flag from one limb to the next.
//
// The product is for the processors that have BMI2 and ADX. mulx
// multiplies and leaves the flags as they are, and adcx and adox add along
// two carries that do not meet: so a row of a product is two chains of
// additions that run side by side, where the portable code waits for one
// carry after another. fp.c calls it where the processor has both.
//
// A function is assembly as a whole, and the compiler adds nothing to it.
// Its arguments come in rdi, rsi and rdx, as the interface of System V
// passes them: the result, a and b. No register is used that a caller
// expects back. A result may be written where an operand lies: both
// operands are read to the end before the result is written.
//
// The prime is 17 * 2^664 - 1: ten limbs of all ones under one that holds
// 17 * 2^24 - 1. The assembly writes 17 * 2^24 as 0x11000000, and calls it
// FP_FOLD as fp.c does.

#if defined(CPU_X86_64)

// What all three end with. `at` is where eleven limbs lie that hold a
// number below 2p: p is taken from it where it is p or more. The number
// and one less FP_FOLD in the highest limb is the number less p: it is
// written to the result, and where it came out below zero, the number
// itself is written over it.
#define FP_X86_64_ONE(i, at, add)                                                                \
    "movq " at "+8*" #i "(%rsp), %rax\n\t"                                                       \
    add ", %rax\n\t"                                                                             \
    "movq %rax, 8*" #i "(%rdi)\n\t"
#define FP_X86_64_KEPT(i, at)                                                                    \
    "movq 8*" #i "(%rdi), %rax\n\t"                                                              \
    "cmovnzq " at "+8*" #i "(%rsp), %rax\n\t"                                                    \
    "movq %rax, 8*" #i "(%rdi)\n\t"
#define FP_X86_64_BELOW(at)                                                                      \
    FP_X86_64_ONE(0, at, "addq $1")                                                              \
    FP_X86_64_ONE(1, at, "adcq $0")                                                              \
    FP_X86_64_ONE(2, at, "adcq $0")                                                              \
    FP_X86_64_ONE(3, at, "adcq $0")                                                              \
    FP_X86_64_ONE(4, at, "adcq $0")                                                              \
    FP_X86_64_ONE(5, at, "adcq $0")                                                              \
    FP_X86_64_ONE(6, at, "adcq $0")                                                              \
    FP_X86_64_ONE(7, at, "adcq $0")                                                              \
    FP_X86_64_ONE(8, at, "adcq $0")                                                              \
    FP_X86_64_ONE(9, at, "adcq $0")                                                              \
    "movq " at "+80(%rsp), %rax\n\t"                                                             \
    "adcq $0, %rax\n\t"                                                                          \
    "movl $0x11000000, %ecx\n\t"                                                                 \
    "subq %rcx, %rax\n\t"                                                                        \
    "movq %rax, 80(%rdi)\n\t"                                                                    \
    "sbbq %rcx, %rcx\n\t"                                                                        \
    FP_X86_64_KEPT(0, at)                                                                        \
    FP_X86_64_KEPT(1, at)                                                                        \
    FP_X86_64_KEPT(2, at)                                                                        \
    FP_X86_64_KEPT(3, at)                                                                        \
    FP_X86_64_KEPT(4, at)                                                                        \
    FP_X86_64_KEPT(5, at)                                                                        \
    FP_X86_64_KEPT(6, at)                                                                        \
    FP_X86_64_KEPT(7, at)                                                                        \
    FP_X86_64_KEPT(8, at)                                                                        \
    FP_X86_64_KEPT(9, at)                                                                        \
    FP_X86_64_KEPT(10, at)

// A limb of a sum or of a difference of the two operands, into the eleven
// limbs under the stack pointer, which a function that calls nothing may
// write to.
#define FP_X86_64_LIMB(i, operation)                                                             \
    "movq 8*" #i "(%rsi), %rax\n\t"                                                              \
    operation " 8*" #i "(%rdx), %rax\n\t"                                                        \
    "movq %rax, -88+8*" #i "(%rsp)\n\t"
#define FP_X86_64_LIMBS(first, next)                                                             \
    FP_X86_64_LIMB(0, first)                                                                     \
    FP_X86_64_LIMB(1, next)                                                                      \
    FP_X86_64_LIMB(2, next)                                                                      \
    FP_X86_64_LIMB(3, next)                                                                      \
    FP_X86_64_LIMB(4, next)                                                                      \
    FP_X86_64_LIMB(5, next)                                                                      \
    FP_X86_64_LIMB(6, next)                                                                      \
    FP_X86_64_LIMB(7, next)                                                                      \
    FP_X86_64_LIMB(8, next)                                                                      \
    FP_X86_64_LIMB(9, next)                                                                      \
    FP_X86_64_LIMB(10, next)

// a + b: the sum, which has room in the limbs, and then p taken from it
// where it is p or more.
[[gnu::naked]] void fp_add(struct fp *, const struct fp *, const struct fp *)
{
    __asm__(FP_X86_64_LIMBS("addq", "adcq") FP_X86_64_BELOW("-88") "ret");
}

// a - b: the difference, and where it came out below zero, p added to it,
// which is one taken from the lowest limb and FP_FOLD added to the highest.
#define FP_X86_64_BACK(i)                                                                        \
    "movq -88+8*" #i "(%rsp), %rax\n\t"                                                          \
    "sbbq $0, %rax\n\t"                                                                          \
    "movq %rax, 8*" #i "(%rdi)\n\t"
[[gnu::naked]] void fp_sub(struct fp *, const struct fp *, const struct fp *)
{
    __asm__(FP_X86_64_LIMBS("subq", "sbbq")
            // All ones where a was below b, and the one that is taken.
            "sbbq %rcx, %rcx\n\t"
            "movq %rcx, %r8\n\t"
            "andq $1, %r8\n\t"
            "movq -88(%rsp), %rax\n\t"
            "subq %r8, %rax\n\t"
            "movq %rax, (%rdi)\n\t"
            FP_X86_64_BACK(1)
            FP_X86_64_BACK(2)
            FP_X86_64_BACK(3)
            FP_X86_64_BACK(4)
            FP_X86_64_BACK(5)
            FP_X86_64_BACK(6)
            FP_X86_64_BACK(7)
            FP_X86_64_BACK(8)
            FP_X86_64_BACK(9)
            "movq -8(%rsp), %rax\n\t"
            "sbbq $0, %rax\n\t"
            "andl $0x11000000, %ecx\n\t"
            "addq %rcx, %rax\n\t"
            "movq %rax, 80(%rdi)\n\t"
            "ret");
}

// A column of the first row of a product: limb j of a times the limb of b
// in rdx, with the high half of the column before added to its low half.
#define FP_X86_64_FIRST(j, low, high, carried)                                                   \
    "mulxq 8*" #j "(%rsi), " low ", " high "\n\t"                                                \
    "adcq " carried ", " low "\n\t"                                                              \
    "movq " low ", 8*" #j "(%rsp)\n\t"

// A column of a later row, row i: the same product, added to limb i + j of
// what the rows before left. adcx adds the high half of the column before,
// and adox what the limb held; rax is zero.
#define FP_X86_64_COLUMN(j, i, low, high, carried)                                               \
    "mulxq 8*" #j "(%rsi), " low ", " high "\n\t"                                                \
    "adcxq " carried ", " low "\n\t"                                                             \
    "adoxq 8*(" #i "+" #j ")(%rsp), " low "\n\t"                                                 \
    "movq " low ", 8*(" #i "+" #j ")(%rsp)\n\t"
#define FP_X86_64_ROW(i)                                                                         \
    "movq 8*" #i "(%rcx), %rdx\n\t"                                                              \
    "xorl %eax, %eax\n\t"                                                                        \
    FP_X86_64_COLUMN(0, i, "%r8", "%r9", "%rax")                                                 \
    FP_X86_64_COLUMN(1, i, "%r10", "%r11", "%r9")                                                \
    FP_X86_64_COLUMN(2, i, "%r8", "%r9", "%r11")                                                 \
    FP_X86_64_COLUMN(3, i, "%r10", "%r11", "%r9")                                                \
    FP_X86_64_COLUMN(4, i, "%r8", "%r9", "%r11")                                                 \
    FP_X86_64_COLUMN(5, i, "%r10", "%r11", "%r9")                                                \
    FP_X86_64_COLUMN(6, i, "%r8", "%r9", "%r11")                                                 \
    FP_X86_64_COLUMN(7, i, "%r10", "%r11", "%r9")                                                \
    FP_X86_64_COLUMN(8, i, "%r8", "%r9", "%r11")                                                 \
    FP_X86_64_COLUMN(9, i, "%r10", "%r11", "%r9")                                                \
    FP_X86_64_COLUMN(10, i, "%r8", "%r9", "%r11")                                                \
    "adcxq %rax, %r9\n\t"                                                                        \
    "adoxq %rax, %r9\n\t"                                                                        \
    "movq %r9, 8*(" #i "+11)(%rsp)\n\t"

// A column of the reduction: limb j of the product times FP_FOLD, added
// ten limbs higher, as fp_reduce() of fp.c adds it.
#define FP_X86_64_FOLDED(j, low, high, carried)                                                  \
    "mulxq 8*" #j "(%rsp), " low ", " high "\n\t"                                                \
    "adcxq " carried ", " low "\n\t"                                                             \
    "adoxq 8*(10+" #j ")(%rsp), " low "\n\t"                                                     \
    "movq " low ", 8*(10+" #j ")(%rsp)\n\t"

// a b / 2^704 modulo p. The product is written to the stack, 22 limbs of
// it; the ten lowest are folded into those above, then the eleventh, which
// the folding has changed, and what stands in the eleven highest limbs is
// below 2p.
[[gnu::naked]] void fp_mul_x86_64(struct fp *, const struct fp *, const struct fp *)
{
    __asm__("movq %rdx, %rcx\n\t"
            "subq $176, %rsp\n\t"
            "movq (%rcx), %rdx\n\t"
            "mulxq (%rsi), %r8, %r9\n\t"
            "movq %r8, (%rsp)\n\t"
            "mulxq 8(%rsi), %r10, %r11\n\t"
            "addq %r9, %r10\n\t"
            "movq %r10, 8(%rsp)\n\t"
            FP_X86_64_FIRST(2, "%r8", "%r9", "%r11")
            FP_X86_64_FIRST(3, "%r10", "%r11", "%r9")
            FP_X86_64_FIRST(4, "%r8", "%r9", "%r11")
            FP_X86_64_FIRST(5, "%r10", "%r11", "%r9")
            FP_X86_64_FIRST(6, "%r8", "%r9", "%r11")
            FP_X86_64_FIRST(7, "%r10", "%r11", "%r9")
            FP_X86_64_FIRST(8, "%r8", "%r9", "%r11")
            FP_X86_64_FIRST(9, "%r10", "%r11", "%r9")
            FP_X86_64_FIRST(10, "%r8", "%r9", "%r11")
            "adcq $0, %r9\n\t"
            "movq %r9, 88(%rsp)\n\t"
            FP_X86_64_ROW(1)
            FP_X86_64_ROW(2)
            FP_X86_64_ROW(3)
            FP_X86_64_ROW(4)
            FP_X86_64_ROW(5)
            FP_X86_64_ROW(6)
            FP_X86_64_ROW(7)
            FP_X86_64_ROW(8)
            FP_X86_64_ROW(9)
            FP_X86_64_ROW(10)
            // The ten lowest limbs, folded.
            "movl $0x11000000, %edx\n\t"
            "xorl %eax, %eax\n\t"
            FP_X86_64_FOLDED(0, "%r8", "%r9", "%rax")
            FP_X86_64_FOLDED(1, "%r10", "%r11", "%r9")
            FP_X86_64_FOLDED(2, "%r8", "%r9", "%r11")
            FP_X86_64_FOLDED(3, "%r10", "%r11", "%r9")
            FP_X86_64_FOLDED(4, "%r8", "%r9", "%r11")
            FP_X86_64_FOLDED(5, "%r10", "%r11", "%r9")
            FP_X86_64_FOLDED(6, "%r8", "%r9", "%r11")
            FP_X86_64_FOLDED(7, "%r10", "%r11", "%r9")
            FP_X86_64_FOLDED(8, "%r8", "%r9", "%r11")
            FP_X86_64_FOLDED(9, "%r10", "%r11", "%r9")
            // The product of two numbers below p is below 2^1338: its
            // highest limb is nothing, and the one under it is below 2^58
            // and has room for what the folding carries into it.
            "adcxq %rax, %r11\n\t"
            "adoxq 160(%rsp), %r11\n\t"
            "movq 168(%rsp), %r8\n\t"
            // The eleventh, into the two highest.
            "mulxq 80(%rsp), %rax, %rdx\n\t"
            "addq %rax, %r11\n\t"
            "adcq %rdx, %r8\n\t"
            "movq %r11, 160(%rsp)\n\t"
            "movq %r8, 168(%rsp)\n\t"
            FP_X86_64_BELOW("88")
            "addq $176, %rsp\n\t"
            "ret");
}

#endif
