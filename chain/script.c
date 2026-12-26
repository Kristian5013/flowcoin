// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/script.h"

#include "crypto/keccak.h"

#include <stdckdint.h>
#include <string.h>

// The two stacks. An item lies in a place of its own and stays there for
// as long as it is on a stack: what moves when the order of the items
// changes is the numbers of their places. `order` holds every place once:
// those of the items of the stack first, from the lowest item to the top
// one, those of the second stack last, with its top item the first of
// them, and between the two the places that are free.
struct script_stack {
    size_t depth;
    size_t aside;
    uint8_t order[SCRIPT_STACK_MAX];
    uint8_t len[SCRIPT_STACK_MAX];
    uint8_t bytes[SCRIPT_STACK_MAX][SCRIPT_ITEM_MAX];
};

static_assert(SCRIPT_STACK_MAX <= UINT8_MAX && SCRIPT_ITEM_MAX <= UINT8_MAX);

// The place of the item that lies `under` items under the top one.
static size_t script_place(const struct script_stack *stack, size_t under)
{
    return stack->order[stack->depth - 1 - under];
}

static bool script_push(struct script_stack *stack, const uint8_t *bytes, size_t len)
{
    if (stack->depth + stack->aside == SCRIPT_STACK_MAX) {
        return false;
    }
    const size_t place = stack->order[stack->depth++];

    stack->len[place] = (uint8_t)len;
    memcpy(stack->bytes[place], bytes, len);
    return true;
}

static bool script_drop(struct script_stack *stack)
{
    if (stack->depth == 0) {
        return false;
    }
    stack->depth--;
    return true;
}

// Puts a copy of the item that lies `under` items under the top one on
// the stack, if there is such an item. A program may ask for any number:
// one below zero is, without its sign, more than a stack holds.
static bool script_copy(struct script_stack *stack, uint64_t under)
{
    if (under >= stack->depth) {
        return false;
    }
    const size_t place = script_place(stack, (size_t)under);

    return script_push(stack, stack->bytes[place], stack->len[place]);
}

// Moves the item that lies `under` items under the top one to the top, if
// there is such an item.
static bool script_raise(struct script_stack *stack, uint64_t under)
{
    if (under >= stack->depth) {
        return false;
    }
    uint8_t *moved = &stack->order[stack->depth - 1 - (size_t)under];
    const uint8_t place = *moved;

    memmove(moved, moved + 1, (size_t)under);
    stack->order[stack->depth - 1] = place;
    return true;
}

// Exchanges two places of the order.
static void script_exchange(struct script_stack *stack, size_t one, size_t other)
{
    const uint8_t place = stack->order[one];

    stack->order[one] = stack->order[other];
    stack->order[other] = place;
}

// The item that lies `under` items under the top one as a number, if
// there is such an item and it is a number.
static bool script_number(const struct script_stack *stack, size_t under, int64_t *number)
{
    if (under >= stack->depth) {
        return false;
    }
    const uint8_t *bytes = stack->bytes[script_place(stack, under)];
    const size_t len = stack->len[script_place(stack, under)];
    uint64_t size = 0;

    if (len > SCRIPT_NUMBER_MAX) {
        return false;
    }
    if (len == 0) {
        *number = 0;
        return true;
    }
    // A number has no byte that it could do without: its last byte holds
    // more than the sign, or the byte before it has its highest bit set,
    // which then is no sign.
    if ((bytes[len - 1] & 0x7f) == 0 && (len == 1 || (bytes[len - 2] & 0x80) == 0)) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        size |= (uint64_t)bytes[i] << (8 * i);
    }
    size &= ~(UINT64_C(0x80) << (8 * (len - 1)));
    *number = (bytes[len - 1] & 0x80) != 0 ? -(int64_t)size : (int64_t)size;
    return true;
}

static bool script_pop_number(struct script_stack *stack, int64_t *number)
{
    return script_number(stack, 0, number) && script_drop(stack);
}

static bool script_pop_truth(struct script_stack *stack, bool *truth)
{
    int64_t number;

    // A number below zero is, without its sign, more than one.
    if (!script_pop_number(stack, &number) || (uint64_t)number > 1) {
        return false;
    }
    *truth = number == 1;
    return true;
}

// Puts a number on the stack, or a truth, which is the number 0 or 1. The
// lowest number that 64 bits hold is none: it has no bytes of this form.
static bool script_push_number(struct script_stack *stack, int64_t number)
{
    uint8_t bytes[SCRIPT_NUMBER_MAX];
    uint64_t size = number < 0 ? -(uint64_t)number : (uint64_t)number;
    size_t len = 0;

    if (number == INT64_MIN) {
        return false;
    }
    for (; size != 0; size >>= 8) {
        bytes[len++] = (uint8_t)size;
    }
    // The sign is the highest bit of the last byte, and where the size of
    // the number needs that bit, a byte is added for the sign.
    if (len != 0 && (bytes[len - 1] & 0x80) != 0) {
        bytes[len++] = 0;
    }
    if (number < 0) {
        bytes[len - 1] |= 0x80;
    }
    return script_push(stack, bytes, len);
}

// Whether the transaction is signed under the key of a digest, which is
// then noted as wanted. The keys stand in the order of their digests, and
// the digest of each key that is looked at is computed here.
static bool script_signed(const struct script_asked *asked, const uint8_t *named)
{
    size_t low = 0;
    size_t high = asked->signers;

    while (low < high) {
        const size_t middle = low + (high - low) / 2;
        uint8_t digest[SCRIPT_DIGEST_BYTES];

        script_key_digest(digest, asked->keys + middle * asked->stride);
        const int order = memcmp(digest, named, SCRIPT_DIGEST_BYTES);

        if (order < 0) {
            low = middle + 1;
        } else if (order > 0) {
            high = middle;
        } else {
            asked->wanted[middle / 8] |= (uint8_t)(1 << middle % 8);
            return true;
        }
    }
    return false;
}

// Takes a number of keys, the digests of the keys and the number of them
// that is wanted: whether the transaction is signed under that many of
// them.
static bool script_multisig(struct script_stack *stack, const struct script_asked *asked,
                            bool *truth)
{
    int64_t keys;
    int64_t wanted;
    int64_t found = 0;

    // The keys, and under them the number that is wanted. A number below
    // zero is, without its sign, more than a stack holds.
    if (!script_pop_number(stack, &keys) || (uint64_t)keys >= stack->depth) {
        return false;
    }
    for (int64_t k = 0; k < keys; k++) {
        const size_t place = script_place(stack, 0);

        if (stack->len[place] != SCRIPT_DIGEST_BYTES) {
            return false;
        }
        found += script_signed(asked, stack->bytes[place]);
        stack->depth--;
    }
    if (!script_pop_number(stack, &wanted) || (uint64_t)wanted > (uint64_t)keys) {
        return false;
    }
    *truth = found == wanted;
    return true;
}

// Whether a byte is an operation that is neither an item nor one of the
// four that decide what runs.
static bool script_known(uint8_t operation)
{
    switch (operation) {
    case SCRIPT_NOP:
    case SCRIPT_VERIFY:
    case SCRIPT_RETURN:
    case SCRIPT_TOALTSTACK:
    case SCRIPT_FROMALTSTACK:
    case SCRIPT_2DROP:
    case SCRIPT_2DUP:
    case SCRIPT_3DUP:
    case SCRIPT_2OVER:
    case SCRIPT_2ROT:
    case SCRIPT_2SWAP:
    case SCRIPT_IFDUP:
    case SCRIPT_DEPTH:
    case SCRIPT_DROP:
    case SCRIPT_DUP:
    case SCRIPT_NIP:
    case SCRIPT_OVER:
    case SCRIPT_PICK:
    case SCRIPT_ROLL:
    case SCRIPT_ROT:
    case SCRIPT_SWAP:
    case SCRIPT_TUCK:
    case SCRIPT_CAT:
    case SCRIPT_SIZE:
    case SCRIPT_EQUAL:
    case SCRIPT_EQUALVERIFY:
    case SCRIPT_1ADD:
    case SCRIPT_1SUB:
    case SCRIPT_NEGATE:
    case SCRIPT_ABS:
    case SCRIPT_NOT:
    case SCRIPT_0NOTEQUAL:
    case SCRIPT_ADD:
    case SCRIPT_SUB:
    case SCRIPT_BOOLAND:
    case SCRIPT_BOOLOR:
    case SCRIPT_NUMEQUAL:
    case SCRIPT_NUMEQUALVERIFY:
    case SCRIPT_NUMNOTEQUAL:
    case SCRIPT_LESSTHAN:
    case SCRIPT_GREATERTHAN:
    case SCRIPT_LESSTHANOREQUAL:
    case SCRIPT_GREATERTHANOREQUAL:
    case SCRIPT_MIN:
    case SCRIPT_MAX:
    case SCRIPT_WITHIN:
    case SCRIPT_SHAKE256:
    case SCRIPT_CHECKSIG:
    case SCRIPT_CHECKSIGVERIFY:
    case SCRIPT_CHECKMULTISIG:
    case SCRIPT_CHECKMULTISIGVERIFY:
    case SCRIPT_CHECKHEIGHTVERIFY:
    case SCRIPT_CHECKAGEVERIFY:
        return true;
    default:
        return false;
    }
}

// One such operation.
static bool script_step(struct script_stack *stack, uint8_t operation, size_t *digests,
                        const struct script_asked *asked)
{
    int64_t a;
    int64_t b;
    int64_t c;
    bool truth;

    switch (operation) {
    case SCRIPT_NOP:
        return true;
    case SCRIPT_VERIFY:
        return script_pop_truth(stack, &truth) && truth;
    case SCRIPT_RETURN:
        return false;

    case SCRIPT_TOALTSTACK:
        // The place of the top item becomes the first of the free ones,
        // and from there the last of them, which is then the top of the
        // second stack.
        if (!script_drop(stack)) {
            return false;
        }
        stack->aside++;
        script_exchange(stack, stack->depth, SCRIPT_STACK_MAX - stack->aside);
        return true;
    case SCRIPT_FROMALTSTACK:
        if (stack->aside == 0) {
            return false;
        }
        script_exchange(stack, stack->depth, SCRIPT_STACK_MAX - stack->aside);
        stack->aside--;
        stack->depth++;
        return true;
    case SCRIPT_2DROP:
        return script_drop(stack) && script_drop(stack);
    case SCRIPT_2DUP:
        return script_copy(stack, 1) && script_copy(stack, 1);
    case SCRIPT_3DUP:
        return script_copy(stack, 2) && script_copy(stack, 2) && script_copy(stack, 2);
    case SCRIPT_2OVER:
        return script_copy(stack, 3) && script_copy(stack, 3);
    case SCRIPT_2ROT:
        return script_raise(stack, 5) && script_raise(stack, 5);
    case SCRIPT_2SWAP:
        return script_raise(stack, 3) && script_raise(stack, 3);
    case SCRIPT_IFDUP:
        if (!script_number(stack, 0, &a) || (uint64_t)a > 1) {
            return false;
        }
        return a == 0 || script_copy(stack, 0);
    case SCRIPT_DEPTH:
        return script_push_number(stack, (int64_t)stack->depth);
    case SCRIPT_DROP:
        return script_drop(stack);
    case SCRIPT_DUP:
        return script_copy(stack, 0);
    case SCRIPT_NIP:
        return script_raise(stack, 1) && script_drop(stack);
    case SCRIPT_OVER:
        return script_copy(stack, 1);
    case SCRIPT_PICK:
        return script_pop_number(stack, &a) && script_copy(stack, (uint64_t)a);
    case SCRIPT_ROLL:
        return script_pop_number(stack, &a) && script_raise(stack, (uint64_t)a);
    case SCRIPT_ROT:
        return script_raise(stack, 2);
    case SCRIPT_SWAP:
        return script_raise(stack, 1);
    case SCRIPT_TUCK:
        return script_raise(stack, 1) && script_copy(stack, 1);

    case SCRIPT_CAT: {
        if (stack->depth < 2) {
            return false;
        }
        const size_t top = script_place(stack, 0);
        const size_t under = script_place(stack, 1);
        const size_t len = stack->len[under];

        if (stack->len[top] > SCRIPT_ITEM_MAX - len) {
            return false;
        }
        memcpy(stack->bytes[under] + len, stack->bytes[top], stack->len[top]);
        stack->len[under] = (uint8_t)(len + stack->len[top]);
        stack->depth--;
        return true;
    }
    case SCRIPT_SIZE:
        return stack->depth != 0 && script_push_number(stack, stack->len[script_place(stack, 0)]);
    case SCRIPT_EQUAL:
    case SCRIPT_EQUALVERIFY: {
        if (stack->depth < 2) {
            return false;
        }
        const size_t top = script_place(stack, 0);
        const size_t under = script_place(stack, 1);

        truth = stack->len[top] == stack->len[under] &&
                memcmp(stack->bytes[top], stack->bytes[under], stack->len[top]) == 0;
        stack->depth -= 2;
        return operation == SCRIPT_EQUAL ? script_push_number(stack, truth) : truth;
    }

    case SCRIPT_1ADD:
        return script_pop_number(stack, &a) && !ckd_add(&a, a, 1) && script_push_number(stack, a);
    case SCRIPT_1SUB:
        return script_pop_number(stack, &a) && !ckd_sub(&a, a, 1) && script_push_number(stack, a);
    case SCRIPT_NEGATE:
        return script_pop_number(stack, &a) && script_push_number(stack, -a);
    case SCRIPT_ABS:
        return script_pop_number(stack, &a) && script_push_number(stack, a < 0 ? -a : a);
    case SCRIPT_NOT:
        return script_pop_number(stack, &a) && script_push_number(stack, a == 0);
    case SCRIPT_0NOTEQUAL:
        return script_pop_number(stack, &a) && script_push_number(stack, a != 0);
    case SCRIPT_WITHIN:
        return script_pop_number(stack, &c) && script_pop_number(stack, &b) &&
               script_pop_number(stack, &a) && script_push_number(stack, b <= a && a < c);

    case SCRIPT_SHAKE256: {
        if (stack->depth == 0 || *digests == 0) {
            return false;
        }
        const size_t place = script_place(stack, 0);

        *digests -= 1;
        shake256(stack->bytes[place], SCRIPT_DIGEST_BYTES, stack->bytes[place],
                 stack->len[place]);
        stack->len[place] = SCRIPT_DIGEST_BYTES;
        return true;
    }

    case SCRIPT_CHECKSIG:
    case SCRIPT_CHECKSIGVERIFY:
        if (stack->depth == 0 || stack->len[script_place(stack, 0)] != SCRIPT_DIGEST_BYTES) {
            return false;
        }
        truth = script_signed(asked, stack->bytes[script_place(stack, 0)]);
        stack->depth--;
        return operation == SCRIPT_CHECKSIG ? script_push_number(stack, truth) : truth;
    case SCRIPT_CHECKMULTISIG:
    case SCRIPT_CHECKMULTISIGVERIFY:
        if (!script_multisig(stack, asked, &truth)) {
            return false;
        }
        return operation == SCRIPT_CHECKMULTISIG ? script_push_number(stack, truth) : truth;

    case SCRIPT_CHECKHEIGHTVERIFY:
        return script_number(stack, 0, &a) && a >= 0 && asked->height >= a;
    case SCRIPT_CHECKAGEVERIFY:
        return script_number(stack, 0, &a) && a >= 0 && asked->age >= a;

    default:
        break;
    }

    // What is left takes two numbers, if it is an operation at all.
    if (!script_known(operation) || !script_pop_number(stack, &b) ||
        !script_pop_number(stack, &a)) {
        return false;
    }
    switch (operation) {
    case SCRIPT_ADD:
        return !ckd_add(&a, a, b) && script_push_number(stack, a);
    case SCRIPT_SUB:
        return !ckd_sub(&a, a, b) && script_push_number(stack, a);
    case SCRIPT_BOOLAND:
        return script_push_number(stack, a != 0 && b != 0);
    case SCRIPT_BOOLOR:
        return script_push_number(stack, a != 0 || b != 0);
    case SCRIPT_NUMEQUAL:
        return script_push_number(stack, a == b);
    case SCRIPT_NUMEQUALVERIFY:
        return a == b;
    case SCRIPT_NUMNOTEQUAL:
        return script_push_number(stack, a != b);
    case SCRIPT_LESSTHAN:
        return script_push_number(stack, a < b);
    case SCRIPT_GREATERTHAN:
        return script_push_number(stack, a > b);
    case SCRIPT_LESSTHANOREQUAL:
        return script_push_number(stack, a <= b);
    case SCRIPT_GREATERTHANOREQUAL:
        return script_push_number(stack, a >= b);
    case SCRIPT_MIN:
        return script_push_number(stack, a < b ? a : b);
    default:
        // SCRIPT_MAX, which is the one that is left.
        return script_push_number(stack, a > b ? a : b);
    }
}

static_assert(SCRIPT_DIGEST_BYTES <= SCRIPT_ITEM_MAX);

bool script_run(const uint8_t *program, size_t program_len, const uint8_t *given,
                size_t given_len, const struct script_asked *asked)
{
    // No item is read that was not written, so only the order is set.
    struct script_stack stack;

    if (program_len > SCRIPT_PROGRAM_MAX) {
        return false;
    }
    stack.depth = 0;
    stack.aside = 0;
    for (size_t i = 0; i < SCRIPT_STACK_MAX; i++) {
        stack.order[i] = (uint8_t)i;
    }
    for (size_t at = 0; at < given_len;) {
        const size_t len = given[at++];

        if (len > SCRIPT_ITEM_MAX || len > given_len - at ||
            !script_push(&stack, given + at, len)) {
            return false;
        }
        at += len;
    }

    size_t digests = (program_len + given_len + SCRIPT_DIGEST_EVERY - 1) / SCRIPT_DIGEST_EVERY;
    // How many SCRIPT_IF and SCRIPT_NOTIF are open, which of them have had
    // their SCRIPT_ELSE, by a bit for each, and the first of them whose
    // part does not run, counted from one: zero while the program runs.
    size_t open = 0;
    uint32_t turned = 0;
    size_t idle = 0;

    for (size_t at = 0; at < program_len;) {
        const uint8_t operation = program[at++];

        if (operation <= SCRIPT_PUSHDATA1) {
            size_t len = operation;

            if (operation == SCRIPT_PUSHDATA1) {
                // Only an item that no single byte is the length of.
                if (at == program_len || program[at] <= SCRIPT_DIRECT_MAX ||
                    program[at] > SCRIPT_ITEM_MAX) {
                    return false;
                }
                len = program[at++];
            }
            if (len > program_len - at) {
                return false;
            }
            // An item that an operation of its own puts on the stack is
            // not written out: a byte that is a number from 1 to 16, or
            // the number -1.
            if (len == 1 && (program[at] == 0x81 || (program[at] >= 1 && program[at] <= 16))) {
                return false;
            }
            if (idle == 0 && !script_push(&stack, program + at, len)) {
                return false;
            }
            at += len;
        } else if (operation == SCRIPT_1NEGATE ||
                   (operation >= SCRIPT_1 && operation <= SCRIPT_16)) {
            const int64_t number = operation == SCRIPT_1NEGATE ? -1 : operation - (SCRIPT_1 - 1);

            if (idle == 0 && !script_push_number(&stack, number)) {
                return false;
            }
        } else if (operation == SCRIPT_IF || operation == SCRIPT_NOTIF) {
            bool truth = false;

            if (open == SCRIPT_NESTED_MAX || (idle == 0 && !script_pop_truth(&stack, &truth))) {
                return false;
            }
            open++;
            if (idle == 0 && truth != (operation == SCRIPT_IF)) {
                idle = open;
            }
        } else if (operation == SCRIPT_ELSE) {
            if (open == 0 || (turned >> open & 1) != 0) {
                return false;
            }
            turned |= (uint32_t)1 << open;
            if (idle == 0) {
                idle = open;
            } else if (idle == open) {
                idle = 0;
            }
        } else if (operation == SCRIPT_ENDIF) {
            if (open == 0) {
                return false;
            }
            if (idle == open) {
                idle = 0;
            }
            turned &= ~((uint32_t)1 << open);
            open--;
        } else if (idle != 0 ? !script_known(operation)
                             : !script_step(&stack, operation, &digests, asked)) {
            return false;
        }
    }
    return open == 0 && stack.depth == 1 && stack.len[stack.order[0]] == 1 &&
           stack.bytes[stack.order[0]][0] == 1;
}

// The name of the digest of a program: cSHAKE256 under it is a function
// of its own, so the digest of a program is the digest of nothing else.
static const uint8_t script_named[] = "FlowCoin script";

void script_digest(uint8_t digest[static SCRIPT_DIGEST_BYTES], const uint8_t *program,
                   size_t program_len)
{
    struct keccak sponge;

    // The string without the zero that ends it.
    cshake256_init(&sponge, script_named, sizeof script_named - 1);
    keccak_absorb(&sponge, program, program_len);
    keccak_squeeze(&sponge, digest, SCRIPT_DIGEST_BYTES);
}

// The name of the digest of a key, which is no digest of a program so.
static const uint8_t script_key_named[] = "FlowCoin key";

void script_key_digest(uint8_t digest[static SCRIPT_DIGEST_BYTES],
                       const uint8_t key[static SCRIPT_KEY_BYTES])
{
    struct keccak sponge;

    cshake256_init(&sponge, script_key_named, sizeof script_key_named - 1);
    keccak_absorb(&sponge, key, SCRIPT_KEY_BYTES);
    keccak_squeeze(&sponge, digest, SCRIPT_DIGEST_BYTES);
}

void script_key_program(uint8_t program[static SCRIPT_KEY_PROGRAM],
                        const uint8_t key[static SCRIPT_KEY_BYTES])
{
    program[0] = SCRIPT_DIGEST_BYTES;
    script_key_digest(program + 1, key);
    program[1 + SCRIPT_DIGEST_BYTES] = SCRIPT_CHECKSIG;
}
