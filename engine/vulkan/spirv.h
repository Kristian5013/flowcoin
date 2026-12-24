// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef CARD_SPIRV_H
#define CARD_SPIRV_H

#include "engine/card.h"

#include <stddef.h>
#include <stdint.h>

// An entry in SPIR-V. A card of the SPIR-V kind runs its words, and a card
// of the PTX kind what cuda/ptx.h makes of them.
//
// The function of a program that builds an entry calls the functions below,
// each of which adds to the entry what it is named for, in the order of
// the calls. What the entry computes with are values: every function that
// computes one returns a number for it, by which the later ones take it.
// A value is there for what comes after it in the same part of the entry:
// one that was computed within a loop or under a condition is not known
// after it, and what is to last is kept in a variable.
//
// A thread of the entry reads and writes the memory of the card at the
// addresses that it was given as parameters, and words that the threads of
// its block share. A word that one thread wrote is there for another when
// both have passed card_code_barrier() since.
//
// C leaves open in which order the values that one call is given are
// computed. An entry is the same words whatever compiled its program only
// where that order makes no difference: where a call is given one value at
// most that a function below computes on the spot.

enum : size_t {
    // The words that an entry is built of, and the bytes that the threads
    // of a block share.
    CARD_WORDS = 32768,
    CARD_SHARED = 16384,
};

// What a value is: true or false, or a number of 32 or of 64 bits. Whether
// a number has a sign is up to the operation that takes it.
enum card_type : unsigned { CARD_BOOL, CARD_WORD, CARD_WIDE };

// The operations, under the names and the numbers that SPIR-V has for
// them. Each takes the values that SPIR-V gives it, in that order, and
// `type` is what its result is.
enum card_op : unsigned {
    // A number made wider or narrower: without a sign, and with one.
    CARD_OP_U_CONVERT = 113,
    CARD_OP_S_CONVERT = 114,
    CARD_OP_I_ADD = 128,
    CARD_OP_I_SUB = 130,
    CARD_OP_I_MUL = 132,
    // The quotient and the remainder of numbers without a sign.
    CARD_OP_U_DIV = 134,
    CARD_OP_U_MOD = 137,
    // Of values that are true or false.
    CARD_OP_LOGICAL_OR = 166,
    CARD_OP_LOGICAL_AND = 167,
    CARD_OP_LOGICAL_NOT = 168,
    // The second value where the first is true, the third where it is not.
    CARD_OP_SELECT = 169,
    CARD_OP_I_EQUAL = 170,
    CARD_OP_I_NOT_EQUAL = 171,
    // Whether the first of two numbers without a sign is the greater, or
    // the less.
    CARD_OP_U_GREATER_THAN = 172,
    CARD_OP_U_LESS_THAN = 176,
    // Shifts by fewer bits than the number has: to the right with zeros
    // coming in, or with copies of the highest bit, and to the left.
    CARD_OP_SHIFT_RIGHT_LOGICAL = 194,
    CARD_OP_SHIFT_RIGHT_ARITHMETIC = 195,
    CARD_OP_SHIFT_LEFT_LOGICAL = 196,
    CARD_OP_BITWISE_OR = 197,
    CARD_OP_BITWISE_XOR = 198,
    CARD_OP_BITWISE_AND = 199,
};

// The value of a number.
uint32_t card_code_number(struct card_code *code, enum card_type type, uint64_t value);

// The result of an operation on `count` values.
uint32_t card_code_do(struct card_code *code, enum card_op op, enum card_type type,
                      const uint32_t *values, size_t count);

// The sum of the four products of the bytes of two words, each byte a
// number with a sign: a word.
uint32_t card_code_dot(struct card_code *code, uint32_t a, uint32_t b);

// The place of the highest bit of a word that is set, from zero for the
// lowest. Of a word of zeros it is the word of ones.
uint32_t card_code_top(struct card_code *code, uint32_t word);

// Parameter `index` of the entry, a wide number.
uint32_t card_code_parameter(struct card_code *code, size_t index);

// The number of the thread in its block, and of its block in the run:
// words.
uint32_t card_code_thread(struct card_code *code);
uint32_t card_code_block(struct card_code *code);

// A variable of the thread, and what it holds. It holds nothing before it
// is set.
uint32_t card_code_variable(struct card_code *code, enum card_type type);
uint32_t card_code_get(struct card_code *code, enum card_type type, uint32_t variable);
void card_code_set(struct card_code *code, uint32_t variable, uint32_t value);

// A number in the memory of the card: the one of the given type that is
// `index` numbers of that type after an address, however far that is. The
// address is a wide number and a multiple of the bytes of the type; the
// index is a number of either width, and a word counts without a sign.
uint32_t card_code_load(struct card_code *code, enum card_type type, uint32_t address,
                        uint32_t index);
void card_code_store(struct card_code *code, enum card_type type, uint32_t address,
                     uint32_t index, uint32_t value);

// Words that the threads of a block share, `words` of them, which with all
// others of the entry take CARD_SHARED bytes at most; and the word of the
// given index among them. They hold nothing before they are stored.
uint32_t card_code_shared(struct card_code *code, size_t words);
uint32_t card_code_shared_load(struct card_code *code, uint32_t shared, uint32_t index);
void card_code_shared_store(struct card_code *code, uint32_t shared, uint32_t index,
                            uint32_t value);

// Where every thread of a block waits for the others. Every thread of a
// block comes to it, and as many times as the others.
void card_code_barrier(struct card_code *code);

// A loop: after card_code_loop() comes what computes its condition, a
// value that is true or false, then card_code_while() with that value,
// what the loop repeats while it is true, and card_code_end().
void card_code_loop(struct card_code *code);
void card_code_while(struct card_code *code, uint32_t condition);

// What runs only where a condition is true: from card_code_if() to
// card_code_end().
void card_code_if(struct card_code *code, uint32_t condition);

// Ends the loop or the condition that was begun last and has not ended.
void card_code_end(struct card_code *code);

// The rest is for what hands an entry to a driver, once the function of its
// program has built it.

enum : uint32_t {
    // The blocks in a row of a run. A run has two dimensions of up to
    // 65535 blocks each on every card, and its blocks are numbered row by
    // row.
    CARD_VULKAN_ROW = 65535,
};

// The module that a driver is given for an entry: its words, and how many
// parameters the entry reads.
struct card_module {
    const uint32_t *words;
    size_t count;
    size_t parameters;
};

// Builds an entry of a program for blocks of `threads` threads. One is
// built at a time: the words stay until card_module_give(), and a thread
// that asks for another entry waits until then.
struct card_module card_module_take(const struct card_program *program, const char *entry,
                                    size_t threads);
void card_module_give(void);

// Writes an entry of a program in SPIR-V as a card of that kind is given
// it, for blocks of `threads` threads, CARD_THREADS at most: the words of
// a module, of which there are no more than CARD_WORDS. Returns how many
// they are. This needs no card and counts none, so the entry that the
// cards run can be looked at, and set against the one that was run before,
// on any machine. One thread at a time calls it; cards may be at work in
// others meanwhile.
[[nodiscard]] size_t card_words(const struct card_program *program, const char *entry,
                                size_t threads, uint32_t *words);

#endif
