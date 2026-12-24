// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/cuda/ptx.h"

#include "engine/vulkan/spirv_numbers.h"

#include <assert.h>
#include <stdarg.h>
#include <string.h>

// The words of a module are read once, from the first to the last. Every
// number that an instruction gives to what it makes is noted with what it
// stands for, and each instruction of the function is written out as the
// instructions of PTX that do the same.
//
// A value has a register of its own, named by its number: %w for a word,
// %d for a wide number, %p for what is true or false. A variable of the
// function is such a register as well, written whenever the variable is
// set, and a read of it is a copy into the register of the value that is
// read. A number that the module declares is moved into its register
// where the entry begins. The driver's compiler makes of the registers
// what it would of any others: it keeps those that are needed.

// What a number of a module stands for, where an instruction asks.
enum card_ptx_kind : uint8_t {
    CARD_PTX_NOTHING,
    // A number that the module declares, in `a` and `b`; a value; a
    // variable of the function. Each has a register.
    CARD_PTX_NUMBER,
    CARD_PTX_VALUE,
    CARD_PTX_LOCAL,
    // What tells a thread its place in its block and the place of its
    // block, as variables and once they are read; the parameters; words
    // that a block shares, `a` of them.
    CARD_PTX_THREADS,
    CARD_PTX_BLOCKS,
    CARD_PTX_OF_THREAD,
    CARD_PTX_OF_BLOCK,
    CARD_PTX_PARAMETERS,
    CARD_PTX_SHARED,
    // Where a number lies: the parameter `a`; the shared words `a` at the
    // index `b`; the memory of the card at the address `a`, as a pointer
    // to all that is there and as one to the number.
    CARD_PTX_AT_PARAMETER,
    CARD_PTX_AT_SHARED,
    CARD_PTX_AT_ADDRESS,
    CARD_PTX_AT_MEMORY,
};

struct card_ptx_id {
    enum card_ptx_kind kind;
    // Of what has a register and of a number in memory, and of a type:
    // the type of its values, of the numbers that it holds, or of what it
    // points to.
    enum card_type type;
    // By the kind. Of a type: the words of an array of words, or of the
    // one that it points to.
    uint32_t a;
    uint32_t b;
};

// What the numbers of the module that is being written stand for. One
// module is written at a time (ptx.h).
static struct card_ptx_id card_ptx_ids[CARD_WORDS];

// A text while it is written.
struct card_ptx {
    char *bytes;
    size_t count;
    // The number above all that the module gives out.
    uint32_t bound;
};

// What a number of the module stands for.
static struct card_ptx_id *card_ptx_of(const struct card_ptx *ptx, uint32_t id)
{
    assert(id < ptx->bound);
    return &card_ptx_ids[id];
}

// From here on a number of the module stands for a value of a type.
static void card_ptx_value(const struct card_ptx *ptx, uint32_t id, enum card_type type)
{
    struct card_ptx_id *const made = card_ptx_of(ptx, id);

    made->kind = CARD_PTX_VALUE;
    made->type = type;
}

// Adds bytes to the text, which keeps room for the zero at its end.
static void card_ptx_bytes(struct card_ptx *ptx, const char *bytes, size_t count)
{
    assert(count < CARD_PTX_BYTES - ptx->count);
    memcpy(ptx->bytes + ptx->count, bytes, count);
    ptx->count += count;
}

// A word in decimal.
static void card_ptx_decimal(struct card_ptx *ptx, uint32_t number)
{
    char digits[10];
    size_t count = 0;

    do {
        digits[sizeof digits - ++count] = (char)('0' + number % 10);
        number /= 10;
    } while (number != 0);
    card_ptx_bytes(ptx, digits + sizeof digits - count, count);
}

// The register of a number of the module that has one.
static void card_ptx_register(struct card_ptx *ptx, uint32_t id)
{
    // The two letters of each type, in the order of the types.
    static const char names[] = "%p%w%d";
    const struct card_ptx_id *const of = card_ptx_of(ptx, id);

    static_assert(CARD_BOOL == 0 && CARD_WORD == 1 && CARD_WIDE == 2);
    assert(of->kind == CARD_PTX_NUMBER || of->kind == CARD_PTX_VALUE ||
           of->kind == CARD_PTX_LOCAL);
    card_ptx_bytes(ptx, &names[2 * of->type], 2);
    card_ptx_decimal(ptx, id);
}

// Writes text in which a mark stands for something to put in: $r for the
// register of a number of the module, $n for a word in decimal, $x for a
// wide number in hexadecimal, $b for the bits of a type, 32 or 64, and $s
// for a text.
static void card_ptx_write(struct card_ptx *ptx, const char *format, ...)
{
    va_list arguments;

    va_start(arguments, format);
    for (const char *at = format; *at != 0; at++) {
        if (*at != '$') {
            card_ptx_bytes(ptx, at, 1);
            continue;
        }
        at++;
        if (*at == 'r') {
            card_ptx_register(ptx, va_arg(arguments, uint32_t));
        } else if (*at == 'n') {
            card_ptx_decimal(ptx, va_arg(arguments, uint32_t));
        } else if (*at == 'x') {
            static const char digits[] = "0123456789abcdef";
            const uint64_t number = va_arg(arguments, uint64_t);
            int shift = 60;

            // From the highest digit that is not zero on.
            while (shift != 0 && number >> shift == 0) {
                shift -= 4;
            }
            card_ptx_bytes(ptx, "0x", 2);
            for (; shift >= 0; shift -= 4) {
                card_ptx_bytes(ptx, &digits[number >> shift & 15], 1);
            }
        } else if (*at == 'b') {
            const enum card_type type = va_arg(arguments, enum card_type);

            assert(type == CARD_WORD || type == CARD_WIDE);
            card_ptx_bytes(ptx, type == CARD_WIDE ? "64" : "32", 2);
        } else {
            const char *const text = va_arg(arguments, const char *);

            assert(*at == 's');
            card_ptx_bytes(ptx, text, strlen(text));
        }
    }
    va_end(arguments);
}

// The type of what a number of the module has in its register.
static enum card_type card_ptx_type(const struct card_ptx *ptx, uint32_t id)
{
    return card_ptx_of(ptx, id)->type;
}

// Whether a number of the module is the number zero.
static bool card_ptx_zero(const struct card_ptx *ptx, uint32_t id)
{
    const struct card_ptx_id *const of = card_ptx_of(ptx, id);

    return of->kind == CARD_PTX_NUMBER && of->a == 0 && of->b == 0;
}

// Leaves in %da the address of a word that the block shares: the index,
// which counts without a sign, times the four bytes of a word after where
// the words begin.
static void card_ptx_shared(struct card_ptx *ptx, const struct card_ptx_id *where)
{
    assert(where->kind == CARD_PTX_AT_SHARED);
    if (card_ptx_type(ptx, where->b) == CARD_WIDE) {
        card_ptx_write(ptx, "shl.b64 %db, $r, 2;\n", where->b);
    } else {
        card_ptx_write(ptx, "cvt.u64.u32 %db, $r;\nshl.b64 %db, %db, 2;\n", where->b);
    }
    card_ptx_write(ptx, "mov.u64 %da, s$n;\nadd.s64 %da, %da, %db;\n", where->a);
}

// Where the entry begins: its name and parameters, its registers, and the
// numbers that the module declares.
static void card_ptx_begin(struct card_ptx *ptx, const struct card_module *module,
                           const char *entry)
{
    card_ptx_write(ptx, ".visible .entry $s(", entry);
    for (uint32_t i = 0; i < module->parameters; i++) {
        card_ptx_write(ptx, "$s.param .u64 p$n", i == 0 ? "" : ", ", i);
    }
    card_ptx_write(ptx,
                   ")\n{\n.reg .pred %p<$n>;\n.reg .b32 %w<$n>;\n.reg .b64 %d<$n>;\n"
                   ".reg .pred %pt, %pu;\n.reg .b32 %wt, %wu;\n.reg .b64 %da, %db;\n",
                   ptx->bound, ptx->bound, ptx->bound);
    for (uint32_t id = 0; id < ptx->bound; id++) {
        const struct card_ptx_id *const of = &card_ptx_ids[id];

        if (of->kind == CARD_PTX_NUMBER) {
            card_ptx_write(ptx, "mov.b$b $r, $x;\n", of->type, id,
                           (uint64_t)of->b << 32 | of->a);
        }
    }
}

// An operation of spirv.h on values in registers: the instruction of PTX
// by its name, with the type that it works on.
static void card_ptx_do(struct card_ptx *ptx, uint32_t op, uint32_t id, const uint32_t *values)
{
    const enum card_type type = card_ptx_type(ptx, id);
    const enum card_type of = card_ptx_type(ptx, values[0]);
    const char *name = nullptr;

    switch (op) {
    case CARD_OP_U_CONVERT:
    case CARD_OP_S_CONVERT:
        name = op == CARD_OP_U_CONVERT ? "u" : "s";
        card_ptx_write(ptx, "cvt.$s$b.$s$b $r, $r;\n", name, type, name, of, id, values[0]);
        return;
    case CARD_OP_LOGICAL_NOT:
        card_ptx_write(ptx, "not.pred $r, $r;\n", id, values[0]);
        return;
    case CARD_OP_SELECT:
        if (type == CARD_BOOL) {
            // PTX selects numbers only. Of two that are true or false:
            // the first where the condition holds, or the second where it
            // does not.
            card_ptx_write(ptx,
                           "and.pred %pt, $r, $r;\nnot.pred %pu, $r;\nand.pred %pu, %pu, $r;\n"
                           "or.pred $r, %pt, %pu;\n",
                           values[0], values[1], values[0], values[2], id);
        } else {
            card_ptx_write(ptx, "selp.b$b $r, $r, $r, $r;\n", type, id, values[1], values[2],
                           values[0]);
        }
        return;
    case CARD_OP_SHIFT_RIGHT_LOGICAL:
    case CARD_OP_SHIFT_RIGHT_ARITHMETIC:
    case CARD_OP_SHIFT_LEFT_LOGICAL:
        // PTX counts the bits of a shift in a word.
        name = op == CARD_OP_SHIFT_RIGHT_LOGICAL      ? "shr.u"
               : op == CARD_OP_SHIFT_RIGHT_ARITHMETIC ? "shr.s"
                                                      : "shl.b";
        if (card_ptx_type(ptx, values[1]) == CARD_WIDE) {
            card_ptx_write(ptx, "cvt.u32.u64 %wt, $r;\n$s$b $r, $r, %wt;\n", values[1], name,
                           type, id, values[0]);
        } else {
            card_ptx_write(ptx, "$s$b $r, $r, $r;\n", name, type, id, values[0], values[1]);
        }
        return;
    case CARD_OP_I_EQUAL:
    case CARD_OP_I_NOT_EQUAL:
    case CARD_OP_U_GREATER_THAN:
    case CARD_OP_U_LESS_THAN:
        name = op == CARD_OP_I_EQUAL          ? "eq"
               : op == CARD_OP_I_NOT_EQUAL    ? "ne"
               : op == CARD_OP_U_GREATER_THAN ? "gt"
                                              : "lt";
        card_ptx_write(ptx, "setp.$s.u$b $r, $r, $r;\n", name, of, id, values[0], values[1]);
        return;
    case CARD_OP_LOGICAL_OR:
    case CARD_OP_LOGICAL_AND:
        card_ptx_write(ptx, "$s.pred $r, $r, $r;\n", op == CARD_OP_LOGICAL_OR ? "or" : "and", id,
                       values[0], values[1]);
        return;
    case CARD_OP_I_ADD:
        name = "add.s";
        break;
    case CARD_OP_I_SUB:
        name = "sub.s";
        break;
    case CARD_OP_I_MUL:
        name = "mul.lo.s";
        break;
    case CARD_OP_U_DIV:
        name = "div.u";
        break;
    case CARD_OP_U_MOD:
        name = "rem.u";
        break;
    case CARD_OP_BITWISE_OR:
        name = "or.b";
        break;
    case CARD_OP_BITWISE_XOR:
        name = "xor.b";
        break;
    default:
        assert(op == CARD_OP_BITWISE_AND);
        name = "and.b";
        break;
    }
    card_ptx_write(ptx, "$s$b $r, $r, $r;\n", name, type, id, values[0], values[1]);
}

size_t card_ptx(char *text, const struct card_module *module, const char *entry)
{
    const uint32_t *const words = module->words;
    struct card_ptx ptx = {.bytes = text};
    size_t length;

    assert(module->count >= 5 && words[3] <= CARD_WORDS);
    ptx.bound = words[3];
    memset(card_ptx_ids, 0, ptx.bound * sizeof card_ptx_ids[0]);
    card_ptx_write(&ptx, ".version 8.8\n.target sm_120a\n.address_size 64\n");
    for (size_t at = 5; at < module->count; at += length) {
        const uint32_t op = words[at] & 0xffff;
        // What follows the first word of the instruction. Of an
        // instruction that makes a value, the type of the value and its
        // number come first.
        const uint32_t *const o = &words[at + 1];

        length = words[at] >> 16;
        assert(length >= 1 && length <= module->count - at);
        switch (op) {
        case CARD_SPIRV_OP_DECORATE:
            if (o[1] == CARD_SPIRV_DECORATION_BUILT_IN) {
                assert(o[2] == CARD_SPIRV_BUILT_IN_LOCAL_INVOCATION_ID ||
                       o[2] == CARD_SPIRV_BUILT_IN_WORKGROUP_ID);
                card_ptx_of(&ptx, o[0])->kind = o[2] == CARD_SPIRV_BUILT_IN_LOCAL_INVOCATION_ID
                                                    ? CARD_PTX_THREADS
                                                    : CARD_PTX_BLOCKS;
            }
            break;
        case CARD_SPIRV_OP_TYPE_BOOL:
        case CARD_SPIRV_OP_TYPE_INT:
            card_ptx_of(&ptx, o[0])->type = op == CARD_SPIRV_OP_TYPE_BOOL ? CARD_BOOL
                                            : o[1] == 64                  ? CARD_WIDE
                                                                          : CARD_WORD;
            break;
        case CARD_SPIRV_OP_TYPE_RUNTIME_ARRAY:
        case CARD_SPIRV_OP_TYPE_STRUCT:
            // Of a structure, what its first member holds: the others of
            // the one that has more are of its type.
            card_ptx_of(&ptx, o[0])->type = card_ptx_type(&ptx, o[1]);
            break;
        case CARD_SPIRV_OP_TYPE_ARRAY:
            // An array of so many words, by the number that says how many.
            card_ptx_of(&ptx, o[0])->a = card_ptx_of(&ptx, o[2])->a;
            break;
        case CARD_SPIRV_OP_TYPE_POINTER: {
            const struct card_ptx_id *const to = card_ptx_of(&ptx, o[2]);
            struct card_ptx_id *const made = card_ptx_of(&ptx, o[0]);

            made->type = to->type;
            made->a = to->a;
            break;
        }
        case CARD_SPIRV_OP_CONSTANT: {
            struct card_ptx_id *const made = card_ptx_of(&ptx, o[1]);

            made->kind = CARD_PTX_NUMBER;
            made->type = card_ptx_type(&ptx, o[0]);
            made->a = o[2];
            made->b = length > 4 ? o[3] : 0;
            break;
        }
        case CARD_SPIRV_OP_VARIABLE: {
            struct card_ptx_id *const made = card_ptx_of(&ptx, o[1]);

            if (o[2] == CARD_SPIRV_CLASS_FUNCTION) {
                made->kind = CARD_PTX_LOCAL;
                made->type = card_ptx_type(&ptx, o[0]);
            } else if (o[2] == CARD_SPIRV_CLASS_PUSH_CONSTANT) {
                made->kind = CARD_PTX_PARAMETERS;
            } else if (o[2] == CARD_SPIRV_CLASS_WORKGROUP) {
                made->kind = CARD_PTX_SHARED;
                made->a = card_ptx_of(&ptx, o[0])->a;
                card_ptx_write(&ptx, ".shared .align 4 .b32 s$n[$n];\n", o[1], made->a);
            } else {
                assert(made->kind == CARD_PTX_THREADS || made->kind == CARD_PTX_BLOCKS);
            }
            break;
        }
        case CARD_SPIRV_OP_FUNCTION:
            card_ptx_begin(&ptx, module, entry);
            break;
        case CARD_SPIRV_OP_LABEL:
            card_ptx_write(&ptx, "L$n:\n", o[0]);
            break;
        case CARD_SPIRV_OP_LOAD: {
            const struct card_ptx_id *const from = card_ptx_of(&ptx, o[2]);
            const enum card_type type = card_ptx_type(&ptx, o[0]);

            card_ptx_value(&ptx, o[1], type);
            if (from->kind == CARD_PTX_THREADS || from->kind == CARD_PTX_BLOCKS) {
                card_ptx_of(&ptx, o[1])->kind = from->kind == CARD_PTX_THREADS
                                                    ? CARD_PTX_OF_THREAD
                                                    : CARD_PTX_OF_BLOCK;
            } else if (from->kind == CARD_PTX_LOCAL && type == CARD_BOOL) {
                card_ptx_write(&ptx, "mov.pred $r, $r;\n", o[1], o[2]);
            } else if (from->kind == CARD_PTX_LOCAL) {
                card_ptx_write(&ptx, "mov.b$b $r, $r;\n", type, o[1], o[2]);
            } else if (from->kind == CARD_PTX_AT_PARAMETER) {
                card_ptx_write(&ptx, "ld.param.u64 $r, [p$n];\n", o[1], from->a);
            } else if (from->kind == CARD_PTX_AT_MEMORY) {
                card_ptx_write(&ptx, "ld.global.u$b $r, [$r];\n", type, o[1], from->a);
            } else {
                card_ptx_shared(&ptx, from);
                card_ptx_write(&ptx, "ld.shared.u32 $r, [%da];\n", o[1]);
            }
            break;
        }
        case CARD_SPIRV_OP_STORE: {
            const struct card_ptx_id *const to = card_ptx_of(&ptx, o[0]);

            if (to->kind == CARD_PTX_LOCAL && to->type == CARD_BOOL) {
                card_ptx_write(&ptx, "mov.pred $r, $r;\n", o[0], o[1]);
            } else if (to->kind == CARD_PTX_LOCAL) {
                card_ptx_write(&ptx, "mov.b$b $r, $r;\n", to->type, o[0], o[1]);
            } else if (to->kind == CARD_PTX_AT_MEMORY) {
                card_ptx_write(&ptx, "st.global.u$b [$r], $r;\n", to->type, to->a, o[1]);
            } else {
                card_ptx_shared(&ptx, to);
                card_ptx_write(&ptx, "st.shared.u32 [%da], $r;\n", o[1]);
            }
            break;
        }
        case CARD_SPIRV_OP_ACCESS_CHAIN: {
            const struct card_ptx_id *const in = card_ptx_of(&ptx, o[2]);
            struct card_ptx_id *const made = card_ptx_of(&ptx, o[1]);

            if (in->kind == CARD_PTX_PARAMETERS) {
                made->kind = CARD_PTX_AT_PARAMETER;
                made->a = card_ptx_of(&ptx, o[3])->a;
            } else if (in->kind == CARD_PTX_SHARED) {
                made->kind = CARD_PTX_AT_SHARED;
                made->a = o[2];
                made->b = o[3];
            } else {
                // The number at an address: the first of the numbers
                // that the one member of what is there holds. spirv.c
                // leads to no other.
                assert(in->kind == CARD_PTX_AT_ADDRESS && length == 6);
                assert(card_ptx_zero(&ptx, o[3]) && card_ptx_zero(&ptx, o[4]));
                made->kind = CARD_PTX_AT_MEMORY;
                made->type = in->type;
                made->a = in->a;
            }
            break;
        }
        case CARD_SPIRV_OP_CONVERT_U_TO_PTR: {
            struct card_ptx_id *const made = card_ptx_of(&ptx, o[1]);

            made->kind = CARD_PTX_AT_ADDRESS;
            made->type = card_ptx_type(&ptx, o[0]);
            made->a = o[2];
            break;
        }
        case CARD_SPIRV_OP_COMPOSITE_EXTRACT: {
            const enum card_ptx_kind of = card_ptx_of(&ptx, o[2])->kind;

            assert((of == CARD_PTX_OF_THREAD || of == CARD_PTX_OF_BLOCK) && o[3] < 3);
            card_ptx_value(&ptx, o[1], CARD_WORD);
            card_ptx_write(&ptx, "mov.u32 $r, $s.$s;\n", o[1],
                           of == CARD_PTX_OF_THREAD ? "%tid" : "%ctaid",
                           o[3] == 0 ? "x" : o[3] == 1 ? "y" : "z");
            break;
        }
        case CARD_SPIRV_OP_EXT_INST:
            // The place of the highest bit that is set: 31 less the zeros
            // above it, and for a word of zeros 31 less 32.
            assert(o[3] == CARD_SPIRV_GLSL_FIND_U_MSB);
            card_ptx_value(&ptx, o[1], CARD_WORD);
            card_ptx_write(&ptx, "clz.b32 %wt, $r;\nmov.b32 %wu, 31;\nsub.s32 $r, %wu, %wt;\n",
                           o[4], o[1]);
            break;
        case CARD_SPIRV_OP_S_DOT:
            card_ptx_value(&ptx, o[1], CARD_WORD);
            card_ptx_write(&ptx, "mov.b32 %wt, 0;\ndp4a.s32.s32 $r, $r, $r, %wt;\n", o[1], o[2],
                           o[3]);
            break;
        case CARD_SPIRV_OP_CONTROL_BARRIER:
            card_ptx_write(&ptx, "bar.sync 0;\n");
            break;
        case CARD_SPIRV_OP_BRANCH:
            card_ptx_write(&ptx, "bra L$n;\n", o[0]);
            break;
        case CARD_SPIRV_OP_BRANCH_CONDITIONAL:
            card_ptx_write(&ptx, "@$r bra L$n;\nbra L$n;\n", o[0], o[1], o[2]);
            break;
        case CARD_SPIRV_OP_RETURN:
            card_ptx_write(&ptx, "ret;\n");
            break;
        case CARD_SPIRV_OP_FUNCTION_END:
            card_ptx_write(&ptx, "}\n");
            break;
        default:
            // An operation of spirv.h, or what a card of the PTX kind has
            // no use for: what the module needs and where it starts, the
            // other things that it says about its numbers, the types that
            // no value has, and where a loop or a condition ends.
            if (op >= CARD_OP_U_CONVERT && op <= CARD_OP_BITWISE_AND) {
                card_ptx_value(&ptx, o[1], card_ptx_type(&ptx, o[0]));
                card_ptx_do(&ptx, op, o[1], o + 2);
            }
            break;
        }
    }
    text[ptx.count] = 0;
    return ptx.count;
}
